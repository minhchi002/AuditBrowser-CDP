"""Command line interface for AuditBrowser CDP."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from auditbrowser_cdp import __version__
from auditbrowser_cdp.agent import BrowserAgentRunner, LocalLLMPlanner
from auditbrowser_cdp.bundle import (
    build_bundle,
    build_merkle_proof,
    inspect_bundle,
    load_hmac_key,
    read_bundle_member_safe,
    verify_bundle,
    verify_merkle_proof,
)
from auditbrowser_cdp.cdp import (
    DEFAULT_ENDPOINT,
    CDPError,
    discover_local_endpoints,
    discover_tabs,
    probe_endpoint,
    resolve_endpoint,
)
from auditbrowser_cdp.diff import compare_many, compare_snapshots
from auditbrowser_cdp.env_audit import capture_environment_audits
from auditbrowser_cdp.integrity import BundleIntegrityMonitor
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.report import (
    render_report_csv,
    render_report_html,
    render_report_markdown,
    render_synthesis_csv,
    render_synthesis_html,
    render_synthesis_markdown,
)
from auditbrowser_cdp.runtime import capture_runtime_audit
from auditbrowser_cdp.schema_check import validate_snapshot_tables
from auditbrowser_cdp.snapshot import (
    SnapshotExtractor,
    TabSnapshot,
    capture_single_tab,
    capture_tab_batch,
)
from auditbrowser_cdp.synthesis import synthesize_tabs

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DIFF = 2


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _write_json(path: str | os.PathLike[str], payload: Any) -> Path:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return target


def _write_text(path: str | os.PathLike[str], content: str) -> Path:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _hmac_key_from_args(args: argparse.Namespace) -> bytes | None:
    return load_hmac_key(
        env_name=str(getattr(args, "hmac_key_env", "") or "").strip() or None,
        key_file=str(getattr(args, "hmac_key_file", "") or "").strip() or None,
    )


def _extractor_from_args(args: argparse.Namespace) -> SnapshotExtractor:
    redactor = Redactor(
        enabled=not bool(getattr(args, "no_redact", False)),
        level=str(getattr(args, "redact_level", "basic") or "basic"),
    )
    return SnapshotExtractor(
        redactor=redactor,
        max_dom_nodes=max(1, int(getattr(args, "max_dom_nodes", 5000) or 5000)),
        capture_logs=not bool(getattr(args, "no_logs", False)),
        log_duration_ms=max(0, int(getattr(args, "logs_duration_ms", 1000) or 0)),
        include_dom=not bool(getattr(args, "no_dom", False)),
        include_storage=not bool(getattr(args, "no_storage", False)),
        include_cookies=not bool(getattr(args, "no_cookies", False)),
        include_page=not bool(getattr(args, "no_structured", False)),
        include_ax=not bool(getattr(args, "no_ax", False)),
        wait_stable_ms=max(0, min(5000, int(getattr(args, "wait_stable_ms", 800) or 0))),
        ignored_attributes=tuple(getattr(args, "ignore_attr", None) or ()),
    )


def _export_payloads(args: argparse.Namespace, report: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """Return {option_name: (bundle_member, content)} for requested report exports."""
    exports: dict[str, tuple[str, str]] = {}
    if getattr(args, "html_out", ""):
        exports["html_out"] = ("exports/report.html", render_report_html(report))
    if getattr(args, "md_out", ""):
        exports["md_out"] = ("exports/report.md", render_report_markdown(report))
    if getattr(args, "csv_out", ""):
        exports["csv_out"] = ("exports/report.csv", render_report_csv(report))
    return exports


def _write_exports(args: argparse.Namespace, report: dict[str, Any]) -> dict[str, Any]:
    written: dict[str, Any] = {}
    for option, (member, content) in _export_payloads(args, report).items():
        path = str(getattr(args, option) or "")
        target = _write_text(path, content)
        written[option] = {"path": str(target), "bundle_member": member, "bytes": len(content.encode("utf-8"))}
    return written


def _add_capture_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="Chrome remote debugging HTTP endpoint, or 'auto' to discover local Chromium (default: http://127.0.0.1:9222)")
    parser.add_argument("--logs-duration-ms", type=int, default=1000, help="Collect Network/Console events for this long (default: 1000)")
    parser.add_argument("--no-logs", action="store_true", help="Skip Network/Console/Log event capture")
    parser.add_argument("--no-dom", action="store_true", help="Skip DOMSnapshot capture")
    parser.add_argument("--no-storage", action="store_true", help="Skip Local/Session Storage capture")
    parser.add_argument("--no-cookies", action="store_true", help="Skip cookie capture")
    parser.add_argument("--no-redact", action="store_true", help="Disable secret/PII redaction (values may be sensitive)")
    parser.add_argument("--redact-level", choices=("basic", "strict"), default="basic", help="basic scrubs secrets/PII; strict hashes all free-form content (default: basic)")
    parser.add_argument("--no-structured", action="store_true", help="Skip structured page extraction (headings/meta/links/forms/tables/JSON-LD)")
    parser.add_argument("--no-ax", action="store_true", help="Skip Accessibility.getFullAXTree summary")
    parser.add_argument("--wait-stable-ms", type=int, default=800, help="Max wait for SPA hydration stability in structured extraction (default: 800, 0 disables)")
    parser.add_argument("--max-dom-nodes", type=int, default=5000, help="Maximum DOM nodes per snapshot (default: 5000)")
    parser.add_argument("--ignore-attr", action="append", default=[], help="DOM attribute name to ignore in diff (repeatable)")
    parser.add_argument("--ignore-path", action="append", default=[], help="DOM path prefix to ignore in diff (repeatable)")
    parser.add_argument("--ignore-storage-key", action="append", default=[], help="Storage key to ignore in diff (repeatable)")
    parser.add_argument("--timeout", type=float, default=20.0, help="CDP command/connection timeout seconds (default: 20)")


def _add_export_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--html-out", default="", help="Write a self-contained HTML report to this path")
    parser.add_argument("--md-out", default="", help="Write a Markdown report to this path")
    parser.add_argument("--csv-out", default="", help="Write a CSV difference report to this path")


def _matrix_export_payloads(args: argparse.Namespace, matrix: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """Return {option_name: (bundle_member, content)} for synthesis matrix exports."""
    exports: dict[str, tuple[str, str]] = {}
    if getattr(args, "matrix_html_out", ""):
        exports["matrix_html_out"] = ("exports/matrix.html", render_synthesis_html(matrix))
    if getattr(args, "matrix_md_out", ""):
        exports["matrix_md_out"] = ("exports/matrix.md", render_synthesis_markdown(matrix))
    if getattr(args, "matrix_csv_out", ""):
        exports["matrix_csv_out"] = ("exports/matrix.csv", render_synthesis_csv(matrix))
    return exports


def _write_matrix_exports(args: argparse.Namespace, matrix: dict[str, Any]) -> dict[str, Any]:
    written: dict[str, Any] = {}
    for option, (member, content) in _matrix_export_payloads(args, matrix).items():
        path = str(getattr(args, option) or "")
        target = _write_text(path, content)
        written[option] = {"path": str(target), "bundle_member": member, "bytes": len(content.encode("utf-8"))}
    return written


def _add_matrix_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--matrix", action="store_true", help="Also build a canonical multi-tab specification matrix")
    parser.add_argument("--matrix-html-out", default="", help="Write a self-contained HTML specification matrix")
    parser.add_argument("--matrix-md-out", default="", help="Write a Markdown specification matrix")
    parser.add_argument("--matrix-csv-out", default="", help="Write a CSV specification matrix")


def _add_hmac_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--hmac-key-env", default="AUDITBROWSER_HMAC_KEY", help="Env var holding an optional HMAC-SHA256 key")
    parser.add_argument("--hmac-key-file", default="", help="Path to a file holding an optional HMAC-SHA256 key")


def _add_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--strict-selectors", action="store_true", help="Fail when a title/url/domain selector matches multiple tabs")
    parser.add_argument("--isolate-failures", action="store_true", help="Keep results from healthy tabs if another tab fails")
    parser.add_argument("--max-concurrency", type=int, default=4, help="Maximum concurrent CDP tab sessions (default: 4)")
    parser.add_argument("--total-timeout", type=float, default=0.0, help="Optional total wall-clock timeout across all tabs (0 disables)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditbrowser",
        description="AuditBrowser CDP — read-only zero-mutation multi-tab CDP auditor with SHA-256 audited bundles.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser("discover", help="List browser tabs exposed by the CDP HTTP endpoint")
    discover.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    discover.add_argument("--timeout", type=float, default=8.0)
    discover.add_argument("--json", action="store_true")

    endpoints = sub.add_parser("endpoints", help="Probe local Chromium CDP endpoints (9222, env, DevToolsActivePort)")
    endpoints.add_argument("--timeout", type=float, default=1.5)
    endpoints.add_argument("--json", action="store_true")

    snapshot = sub.add_parser("snapshot", help="Capture one read-only tab snapshot to JSON")
    snapshot.add_argument("target", help="1-based tab index, target id, or title/url substring")
    snapshot.add_argument("-o", "--output", required=True, help="Output snapshot JSON file")
    snapshot.add_argument("--json", action="store_true")
    _add_capture_args(snapshot)

    compare = sub.add_parser("compare", help="Capture selected tabs live and diff them (read-only CDP)")
    compare.add_argument("targets", nargs="+", help="Tab selectors (cdp:<id>, index, id, prefix, or title/url substring)")
    compare.add_argument("--output", "-o", "--report-out", dest="output", default="", help="Write comparison report JSON")
    compare.add_argument("--bundle", "--bundle-out", dest="bundle", default="", help="Write a SHA-256 audited ZIP bundle")
    compare.add_argument("--fail-on-diff", action="store_true", help="Exit with code 2 when differences are found")
    compare.add_argument("--json", action="store_true", help="Print full report JSON")
    _add_hmac_args(compare)
    _add_batch_args(compare)
    _add_matrix_args(compare)
    _add_export_args(compare)
    _add_capture_args(compare)

    compare_files = sub.add_parser("compare-files", help="Diff saved snapshot JSON files offline (no browser needed)")
    compare_files.add_argument("files", nargs="+", help="One or more snapshot JSON files (first is baseline for 3+)")
    compare_files.add_argument("--output", "-o", "--report-out", dest="output", default="", help="Write comparison report JSON")
    compare_files.add_argument("--bundle", "--bundle-out", dest="bundle", default="", help="Write a SHA-256 audited ZIP bundle")
    compare_files.add_argument("--fail-on-diff", action="store_true")
    compare_files.add_argument("--json", action="store_true")
    compare_files.add_argument("--ignore-attr", action="append", default=[])
    compare_files.add_argument("--ignore-path", action="append", default=[])
    compare_files.add_argument("--ignore-storage-key", action="append", default=[])
    _add_hmac_args(compare_files)
    _add_matrix_args(compare_files)
    _add_export_args(compare_files)

    audit = sub.add_parser("audit", help="Capture live tabs, compare, and write an audited bundle in one step")
    audit.add_argument("targets", nargs="+", help="Tab selectors (cdp:<id>, index, id, prefix, or title/url substring)")
    audit.add_argument("--bundle-out", "--bundle", "-b", dest="bundle_out", required=True, help="Output audited ZIP bundle path")
    audit.add_argument("--report-out", "--output", "-o", dest="report_out", default="", help="Optional report JSON path")
    audit.add_argument("--fail-on-diff", action="store_true")
    audit.add_argument("--json", action="store_true")
    _add_hmac_args(audit)
    _add_batch_args(audit)
    _add_matrix_args(audit)
    _add_export_args(audit)
    _add_capture_args(audit)

    synth = sub.add_parser("synthesize", help="Capture live tabs and build a canonical specification/price matrix")
    synth.add_argument("targets", nargs="+", help="Tab selectors (cdp:<id>, index, id, prefix, or title/url substring)")
    synth.add_argument("--criteria", action="append", default=[], help="Filter to specific criterion names/ids (repeatable)")
    synth.add_argument("--output", "-o", default="", help="Write synthesis matrix JSON")
    synth.add_argument("--bundle", "--bundle-out", dest="bundle", default="", help="Write an audited ZIP bundle containing synthesis.json")
    synth.add_argument("--json", action="store_true", help="Print full matrix JSON")
    _add_hmac_args(synth)
    _add_batch_args(synth)
    _add_export_args(synth)
    _add_capture_args(synth)

    synth_files = sub.add_parser("synthesize-files", help="Build a specification/price matrix from saved snapshot JSON files")
    synth_files.add_argument("files", nargs="+", help="Snapshot JSON files")
    synth_files.add_argument("--criteria", action="append", default=[], help="Filter to specific criterion names/ids (repeatable)")
    synth_files.add_argument("--output", "-o", default="", help="Write synthesis matrix JSON")
    synth_files.add_argument("--bundle", "--bundle-out", dest="bundle", default="", help="Write an audited ZIP bundle containing synthesis.json")
    synth_files.add_argument("--json", action="store_true")
    _add_hmac_args(synth_files)
    _add_export_args(synth_files)

    val_tbl = sub.add_parser("validate-tables", help="Validate extracted page tables against a JSON schema contract")
    val_tbl.add_argument("source", help="Snapshot JSON file or audit bundle (.abzip/.zip)")
    val_tbl.add_argument("--schema", required=True, help="Path to TableContract JSON schema file")
    val_tbl.add_argument("--snapshot-id", default="", help="Select a specific snapshot inside a bundle")
    val_tbl.add_argument("--table", default="", help="1-based table index or caption substring")
    val_tbl.add_argument("--normalized-out", default="", help="Write ISO-normalized rows JSON")
    val_tbl.add_argument("--fail-on-violation", action="store_true", help="Exit with code 2 when violations are found")
    val_tbl.add_argument("--json", action="store_true")

    m_proof = sub.add_parser("merkle-proof", help="Generate a Merkle inclusion proof for one bundle member")
    m_proof.add_argument("bundle", help="Path to audit ZIP bundle")
    m_proof.add_argument("member_path", help="Archive member path inside manifest.json (e.g. report.json)")
    m_proof.add_argument("-o", "--output", default="", help="Write proof JSON to file")
    m_proof.add_argument("--json", action="store_true")

    v_proof = sub.add_parser("verify-proof", help="Verify a Merkle inclusion proof JSON independently")
    v_proof.add_argument("proof", help="Path to Merkle proof JSON")
    v_proof.add_argument("--file", default="", help="Optional payload file bytes to hash-verify against the proof")
    v_proof.add_argument("--expected-root", default="", help="Optional expected Merkle root SHA-256 hex")
    v_proof.add_argument("--json", action="store_true")

    watch = sub.add_parser("watch-bundles", help="Monitor audit bundles for tampering, replacement, or deletion")
    watch.add_argument("path", help="Bundle file or directory containing bundles")
    watch.add_argument("--once", action="store_true", help="Establish baseline (if missing) and run a single scan")
    watch.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds (default: 2.0)")
    watch.add_argument("--max-cycles", type=int, default=0, help="Stop after N polling cycles when not using --once (0 = unlimited)")
    watch.add_argument("--deep-interval", type=float, default=30.0, help="Seconds between full re-verifications (default: 30.0)")
    watch.add_argument("--recursive", action="store_true", help="Scan subdirectories recursively")
    watch.add_argument("--baseline", default="", help="Optional persistent baseline JSON file")
    watch.add_argument("--events-out", default="", help="Optional append-only JSONL alert/event log")
    watch.add_argument("--require-hmac", action="store_true")
    watch.add_argument("--fail-on-alert", action="store_true", help="Exit with code 2 when any integrity alert fires")
    watch.add_argument("--json", action="store_true")
    _add_hmac_args(watch)

    verify = sub.add_parser("verify-bundle", help="Independently verify SHA-256, Merkle root, chunks, manifest and optional HMAC")
    verify.add_argument("bundle", help="Path to audit ZIP bundle")
    verify.add_argument("--expected-sha256", default="", help="Expected archive SHA-256 (hex)")
    verify.add_argument("--require-hmac", action="store_true")
    verify.add_argument("--json", action="store_true")
    _add_hmac_args(verify)

    inspect = sub.add_parser("inspect-bundle", help="Show manifest summary of an audit bundle")
    inspect.add_argument("bundle", help="Path to audit ZIP bundle")
    inspect.add_argument("--json", action="store_true")

    env_audit = sub.add_parser("env-audit", help="Read-only browser environment, exposure & challenge-gate audit")
    env_audit.add_argument("targets", nargs="*", help="Optional tab selectors (defaults to all page tabs)")
    env_audit.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    env_audit.add_argument("--timeout", type=float, default=20.0)
    env_audit.add_argument("--redact-level", choices=("basic", "strict"), default="basic")
    env_audit.add_argument("--no-redact", action="store_true")
    env_audit.add_argument("--output", "-o", default="")
    env_audit.add_argument("--bundle", "--bundle-out", dest="bundle", default="")
    env_audit.add_argument("--fail-on-exposure", action="store_true", help="Exit 2 when challenge gate or high warning found")
    env_audit.add_argument("--json", action="store_true")
    _add_hmac_args(env_audit)

    rt = sub.add_parser("runtime", help="Passively observe fetch/XHR/WebSocket traffic and live heap objects")
    rt.add_argument("target", nargs="?", default="1", help="Tab selector (default: 1)")
    rt.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    rt.add_argument("--duration-ms", type=int, default=1500)
    rt.add_argument("--search", default="", help="Filter globals and heap object previews")
    rt.add_argument("--prototype", action="append", default=[], help="Allowlisted JS prototype to query (repeatable)")
    rt.add_argument("--no-heap", action="store_true", help="Skip Runtime.queryObjects heap inspection")
    rt.add_argument("--timeout", type=float, default=20.0)
    rt.add_argument("--redact-level", choices=("basic", "strict"), default="basic")
    rt.add_argument("--no-redact", action="store_true")
    rt.add_argument("--output", "-o", default="")
    rt.add_argument("--bundle", "--bundle-out", dest="bundle", default="")
    rt.add_argument("--json", action="store_true")
    _add_hmac_args(rt)

    agent = sub.add_parser("agent", help="Run a prompt-driven audit (rehearsal by default; opt-in --allow-interaction)")
    agent.add_argument("prompt", help="Natural-language instruction (EN or VI)")
    agent.add_argument("--target", default="1", help="Primary tab selector (default: 1)")
    agent.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    agent.add_argument("--allow-interaction", action="store_true", help="Enable opt-in ControlledInteractionGuard actuation")
    agent.add_argument("--allow-domain", action="append", default=[], help="Allow navigation only to listed domains (repeatable)")
    agent.add_argument("--max-steps", type=int, default=12)
    agent.add_argument("--wpm", type=float, default=65.0)
    agent.add_argument("--seed", type=int, default=None)
    agent.add_argument("--llm-endpoint", default="", help="Optional loopback OpenAI-compatible chat endpoint")
    agent.add_argument("--llm-model", default="qwen2.5:7b")
    agent.add_argument("--llm-api-key-env", default="")
    agent.add_argument("--allow-remote-llm", action="store_true")
    agent.add_argument("--timeout", type=float, default=20.0)
    agent.add_argument("--redact-level", choices=("basic", "strict"), default="basic")
    agent.add_argument("--no-redact", action="store_true")
    agent.add_argument("--output", "-o", default="")
    agent.add_argument("--bundle", "--bundle-out", dest="bundle", default="")
    agent.add_argument("--json", action="store_true")
    _add_hmac_args(agent)
    return parser


def _load_snapshot_file(path: str) -> TabSnapshot:
    raw = json.loads(Path(path).expanduser().read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"Snapshot file is not a JSON object: {path}")
    if "snapshots" in raw and isinstance(raw["snapshots"], list):
        # Allow comparing a bundle JSON container by taking first snapshot if explicitly provided.
        raise ValueError("Expected a single snapshot object, not a multi-snapshot container.")
    return TabSnapshot.from_dict(raw)


def _compare_from_snapshots(
    snapshots: list[TabSnapshot],
    *,
    labels: list[str] | None = None,
    args: argparse.Namespace,
) -> dict[str, Any]:
    if len(snapshots) == 1:
        return compare_snapshots(snapshots[0], snapshots[0], left_label=(labels or ["A"])[0], right_label=(labels or ["A"])[0], generated_at=None)
    if len(snapshots) == 2:
        return compare_snapshots(
            snapshots[0],
            snapshots[1],
            left_label=(labels or ["tab-1", "tab-2"])[0],
            right_label=(labels or ["tab-1", "tab-2"])[1],
            ignore_attributes=tuple(getattr(args, "ignore_attr", None) or ()),
            ignore_paths=tuple(getattr(args, "ignore_path", None) or ()),
            ignore_storage_keys=tuple(getattr(args, "ignore_storage_key", None) or ()),
        )
    return compare_many(
        snapshots,
        labels=labels,
        baseline_index=0,
        ignore_attributes=tuple(getattr(args, "ignore_attr", None) or ()),
        ignore_paths=tuple(getattr(args, "ignore_path", None) or ()),
        ignore_storage_keys=tuple(getattr(args, "ignore_storage_key", None) or ()),
    )


def _handle_compare_offline(args: argparse.Namespace) -> int:
    paths = [str(p) for p in args.files]
    if not paths:
        raise ValueError("At least one snapshot file is required.")
    snapshots = [_load_snapshot_file(path) for path in paths]
    labels = [Path(path).stem for path in paths]
    report = _compare_from_snapshots(snapshots, labels=labels, args=args)
    if args.output:
        _write_json(args.output, report)
    exports_written = _write_exports(args, report)
    matrix: dict[str, Any] | None = None
    matrix_exports: dict[str, Any] = {}
    want_matrix = bool(
        getattr(args, "matrix", False)
        or getattr(args, "matrix_html_out", "")
        or getattr(args, "matrix_md_out", "")
        or getattr(args, "matrix_csv_out", "")
    )
    if want_matrix:
        matrix = synthesize_tabs(snapshots, labels=labels)
        matrix_exports = _write_matrix_exports(args, matrix)
    bundle_result = None
    if args.bundle:
        extras = {member: content.encode("utf-8") for member, content in _export_payloads(args, report).values()}
        if matrix is not None:
            extras["synthesis.json"] = json.dumps(matrix, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            for member, content in _matrix_export_payloads(args, matrix).values():
                extras[member] = content.encode("utf-8")
        bundle_result = build_bundle(
            report,
            snapshots,
            output_path=args.bundle,
            metadata={"mode": "offline_compare_files", "source_files": [Path(p).name for p in paths]},
            hmac_key=_hmac_key_from_args(args),
            extra_files=extras,
        )
    if args.json or not args.output:
        payload_out: dict[str, Any] = {
            "ok": True,
            "report": report,
            "report_path": args.output or None,
            "exports": exports_written,
            "bundle": bundle_result,
        }
        if matrix is not None:
            payload_out["matrix"] = matrix
            payload_out["matrix_exports"] = matrix_exports
        _print_json(payload_out)
    else:
        payload_out = {
            "ok": True,
            "identical": report.get("identical"),
            "summary": report.get("summary"),
            "report_path": args.output,
            "exports": exports_written,
            "bundle": bundle_result,
        }
        if matrix is not None:
            payload_out["matrix_summary"] = matrix.get("summary")
            payload_out["matrix_exports"] = matrix_exports
        _print_json(payload_out)
    if args.fail_on_diff and not report.get("identical", True):
        return EXIT_DIFF
    return EXIT_OK


def _run_live_compare(args: argparse.Namespace, *, bundle_out: str) -> int:
    endpoint = resolve_endpoint(args.endpoint)
    extractor = _extractor_from_args(args)
    total_timeout = float(getattr(args, "total_timeout", 0.0) or 0.0)
    batch = asyncio.run(
        capture_tab_batch(
            endpoint,
            selectors=list(args.targets),
            extractor=extractor,
            timeout=float(args.timeout),
            total_timeout=total_timeout if total_timeout > 0 else None,
            max_concurrent_tabs=int(getattr(args, "max_concurrency", 4) or 4),
            strict_ambiguity=bool(getattr(args, "strict_selectors", False)),
            isolate_failures=bool(getattr(args, "isolate_failures", False)),
        )
    )
    snapshots: list[TabSnapshot] = batch["snapshots"]
    if not snapshots:
        raise CDPError("All selected tabs failed to capture.")
    labels = [f"tab-{i + 1}:{snap.tab_id[:8]}" for i, snap in enumerate(snapshots)]
    report = _compare_from_snapshots(snapshots, labels=labels, args=args)
    if batch["failed_tabs"]:
        report["failed_tabs"] = batch["failed_tabs"]
    if batch["ambiguity_warnings"]:
        report["ambiguity_warnings"] = batch["ambiguity_warnings"]
    report["telemetry"] = batch["telemetry"]

    report_path = str(getattr(args, "output", "") or getattr(args, "report_out", "") or "")
    if report_path:
        _write_json(report_path, report)
    exports_written = _write_exports(args, report)
    matrix: dict[str, Any] | None = None
    matrix_exports: dict[str, Any] = {}
    want_matrix = bool(
        getattr(args, "matrix", False)
        or getattr(args, "matrix_html_out", "")
        or getattr(args, "matrix_md_out", "")
        or getattr(args, "matrix_csv_out", "")
    )
    if want_matrix:
        matrix_labels = [it["label"] for it in batch["items"] if it["ok"] and it["snapshot"] is not None] if batch["failed_tabs"] else labels
        matrix = synthesize_tabs(
            snapshots,
            labels=matrix_labels,
            failed_tabs=batch["failed_tabs"],
            telemetry=batch["telemetry"],
        )
        matrix_exports = _write_matrix_exports(args, matrix)
    bundle_result = None
    if bundle_out:
        extras = {member: content.encode("utf-8") for member, content in _export_payloads(args, report).values()}
        if matrix is not None:
            extras["synthesis.json"] = json.dumps(matrix, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            for member, content in _matrix_export_payloads(args, matrix).values():
                extras[member] = content.encode("utf-8")
        bundle_result = build_bundle(
            report,
            snapshots,
            output_path=bundle_out,
            metadata={"endpoint": endpoint, "selectors": list(args.targets), "mode": "live_cdp"},
            hmac_key=_hmac_key_from_args(args),
            extra_files=extras,
        )
    if getattr(args, "json", False) or not report_path:
        payload_out: dict[str, Any] = {
            "ok": True,
            "report": report,
            "report_path": report_path or None,
            "exports": exports_written,
            "bundle": bundle_result,
            "telemetry": batch["telemetry"],
            "failed_tabs": batch["failed_tabs"],
            "ambiguity_warnings": batch["ambiguity_warnings"],
        }
        if matrix is not None:
            payload_out["matrix"] = matrix
            payload_out["matrix_exports"] = matrix_exports
        _print_json(payload_out)
    else:
        payload_out = {
            "ok": True,
            "identical": report.get("identical"),
            "summary": report.get("summary"),
            "report_path": report_path,
            "exports": exports_written,
            "bundle": bundle_result,
            "telemetry": batch["telemetry"],
            "failed_tabs": batch["failed_tabs"],
            "ambiguity_warnings": batch["ambiguity_warnings"],
        }
        if matrix is not None:
            payload_out["matrix_summary"] = matrix.get("summary")
            payload_out["matrix_exports"] = matrix_exports
        _print_json(payload_out)
    if getattr(args, "fail_on_diff", False) and not report.get("identical", True):
        return EXIT_DIFF
    return EXIT_OK


def _write_synthesis_outputs(
    args: argparse.Namespace,
    matrix: dict[str, Any],
    snapshots: list[TabSnapshot],
    *,
    metadata: dict[str, Any],
) -> int:
    output_path = str(getattr(args, "output", "") or "")
    if output_path:
        _write_json(output_path, matrix)
    exports_written: dict[str, Any] = {}
    bundle_extras: dict[str, bytes] = {
        "synthesis.json": json.dumps(matrix, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    }
    if getattr(args, "html_out", ""):
        html_c = render_synthesis_html(matrix)
        target = _write_text(args.html_out, html_c)
        exports_written["html_out"] = {"path": str(target), "bundle_member": "exports/matrix.html", "bytes": len(html_c.encode("utf-8"))}
        bundle_extras["exports/matrix.html"] = html_c.encode("utf-8")
    if getattr(args, "md_out", ""):
        md_c = render_synthesis_markdown(matrix)
        target = _write_text(args.md_out, md_c)
        exports_written["md_out"] = {"path": str(target), "bundle_member": "exports/matrix.md", "bytes": len(md_c.encode("utf-8"))}
        bundle_extras["exports/matrix.md"] = md_c.encode("utf-8")
    if getattr(args, "csv_out", ""):
        csv_c = render_synthesis_csv(matrix)
        target = _write_text(args.csv_out, csv_c)
        exports_written["csv_out"] = {"path": str(target), "bundle_member": "exports/matrix.csv", "bytes": len(csv_c.encode("utf-8"))}
        bundle_extras["exports/matrix.csv"] = csv_c.encode("utf-8")

    bundle_result = None
    bundle_out = str(getattr(args, "bundle", "") or "")
    if bundle_out:
        report = _compare_from_snapshots(snapshots, labels=[c["label"] for c in matrix["columns"]], args=args) if snapshots else {"type": "empty"}
        bundle_result = build_bundle(
            report,
            snapshots,
            output_path=bundle_out,
            metadata=metadata,
            hmac_key=_hmac_key_from_args(args),
            extra_files=bundle_extras,
        )
    if getattr(args, "json", False) or not output_path:
        _print_json(
            {
                "ok": True,
                "matrix": matrix,
                "output_path": output_path or None,
                "exports": exports_written,
                "bundle": bundle_result,
            }
        )
    else:
        _print_json(
            {
                "ok": True,
                "summary": matrix.get("summary"),
                "output_path": output_path,
                "exports": exports_written,
                "bundle": bundle_result,
            }
        )
    return EXIT_OK


def _load_snapshot_from_source(source: str, *, snapshot_id: str = "") -> TabSnapshot:
    p = Path(source).expanduser()
    if p.suffix.lower() in (".abzip", ".zip"):
        with zipfile.ZipFile(p, "r") as zf:
            snap_members = sorted(n for n in zf.namelist() if n.startswith("snapshots/") and n.endswith(".json"))
            if not snap_members:
                raise ValueError(f"No snapshot JSON files found inside bundle: {p}")
            chosen: TabSnapshot | None = None
            for member in snap_members:
                raw = json.loads(read_bundle_member_safe(zf, member).decode("utf-8-sig"))
                if not isinstance(raw, dict):
                    continue
                snap = TabSnapshot.from_dict(raw)
                if not snapshot_id or snap.snapshot_id == snapshot_id or Path(member).stem == snapshot_id:
                    chosen = snap
                    break
            if chosen is None:
                raise ValueError(f"Snapshot {snapshot_id!r} not found in bundle: {p}")
            return chosen
    return _load_snapshot_file(str(p))


def _handle_validate_tables(args: argparse.Namespace) -> int:
    schema_path = Path(args.schema).expanduser()
    contract = json.loads(schema_path.read_text(encoding="utf-8-sig"))
    snapshot = _load_snapshot_from_source(args.source, snapshot_id=str(args.snapshot_id or ""))
    result = validate_snapshot_tables(snapshot, contract, table_selector=str(args.table or "") or None)
    if args.normalized_out:
        _write_json(args.normalized_out, result.get("normalized_rows") or [])
    _print_json(result)
    if args.fail_on_violation and not result.get("ok"):
        return EXIT_DIFF
    return EXIT_OK


def _handle_watch_bundles(args: argparse.Namespace) -> int:
    monitor = BundleIntegrityMonitor(
        args.path,
        recursive=bool(args.recursive),
        hmac_key=_hmac_key_from_args(args),
        require_hmac=bool(args.require_hmac),
        deep_verify_interval_sec=float(args.deep_interval),
        baseline_path=args.baseline or None,
        events_jsonl_path=args.events_out or None,
    )
    if args.once:
        baseline_res = None
        if not (args.baseline and Path(args.baseline).expanduser().is_file()):
            baseline_res = monitor.establish_baseline()
        scan_res = monitor.scan_once(force_deep=False)
        all_alerts = list((baseline_res or {}).get("alerts") or []) + list(scan_res.get("alerts") or [])
        payload = {
            "ok": len(all_alerts) == 0,
            "baseline": baseline_res,
            "scan": scan_res,
            "alert_count": len(all_alerts),
            "alerts": all_alerts,
        }
        _print_json(payload)
        if args.fail_on_alert and all_alerts:
            return EXIT_DIFF
        return EXIT_OK

    if not (args.baseline and Path(args.baseline).expanduser().is_file()):
        monitor.establish_baseline()
    max_cycles = max(0, int(args.max_cycles or 0))
    cycles = 0
    total_alerts = 0
    try:
        while max_cycles == 0 or cycles < max_cycles:
            time.sleep(max(0.05, float(args.interval)))
            res = monitor.scan_once()
            cycles += 1
            total_alerts += int(res.get("alert_count") or 0)
            if args.json:
                for evt in res.get("events") or []:
                    print(json.dumps(evt, ensure_ascii=False), flush=True)
            else:
                for alert in res.get("alerts") or []:
                    print(f"[{alert['severity'].upper()}] {alert['event_type']}: {alert['path']} — {alert['message']}", flush=True)
    except KeyboardInterrupt:
        pass
    if args.fail_on_alert and total_alerts > 0:
        return EXIT_DIFF
    return EXIT_OK


def _handle_snapshot(args: argparse.Namespace) -> int:
    endpoint = resolve_endpoint(args.endpoint)
    extractor = _extractor_from_args(args)
    snapshot = asyncio.run(
        capture_single_tab(endpoint, args.target, extractor=extractor, timeout=float(args.timeout))
    )
    page = snapshot.page if isinstance(snapshot.page, dict) else {}
    out = _write_json(args.output, snapshot.to_dict())
    payload = {
        "ok": True,
        "path": str(out),
        "snapshot_id": snapshot.snapshot_id,
        "title": snapshot.title,
        "url": snapshot.url,
        "dom_nodes": len(snapshot.dom),
        "storage_keys": sum(len(v) for v in snapshot.storage.values()),
        "cookies": len(snapshot.cookies),
        "network_events": len(snapshot.network),
        "console_events": len(snapshot.console),
        "headings": len(page.get("headings") or []),
        "links": len(page.get("links") or []),
        "forms": len(page.get("forms") or []),
        "tables": len(page.get("tables") or []),
        "meta_keys": len(page.get("meta") or {}),
        "json_ld_items": len(page.get("json_ld") or []),
        "ax_nodes": int((page.get("accessibility") or {}).get("node_count") or 0),
        "dom_stable": bool(snapshot.capture.get("dom_stable", True)),
        "drift_detected": bool(page.get("drift_detected", False)),
        "content_sha256": snapshot.content_digest(),
        "warnings": snapshot.capture.get("warnings", []),
    }
    _print_json(payload)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "endpoints":
            results = [probe_endpoint(candidate, timeout=float(args.timeout)) for candidate in discover_local_endpoints()]
            _print_json(results)
            return EXIT_OK
        if args.command == "discover":
            endpoint = resolve_endpoint(args.endpoint, timeout=min(float(args.timeout), 2.0))
            tabs = discover_tabs(endpoint, timeout=float(args.timeout))
            if args.json:
                _print_json([tab.to_dict() for tab in tabs])
            else:
                for idx, tab in enumerate(tabs, start=1):
                    print(f"{idx:>2}  {tab.type:<6}  {tab.id[:10]:<10}  {tab.title[:70]}  {tab.url[:120]}")
                _print_json({"ok": True, "count": len(tabs)})
            return EXIT_OK
        if args.command == "snapshot":
            return _handle_snapshot(args)
        if args.command == "compare":
            return _run_live_compare(args, bundle_out=str(args.bundle or ""))
        if args.command == "compare-files":
            return _handle_compare_offline(args)
        if args.command == "audit":
            return _run_live_compare(args, bundle_out=args.bundle_out)
        if args.command == "synthesize":
            endpoint = resolve_endpoint(args.endpoint)
            extractor = _extractor_from_args(args)
            total_timeout = float(getattr(args, "total_timeout", 0.0) or 0.0)
            batch = asyncio.run(
                capture_tab_batch(
                    endpoint,
                    selectors=list(args.targets),
                    extractor=extractor,
                    timeout=float(args.timeout),
                    total_timeout=total_timeout if total_timeout > 0 else None,
                    max_concurrent_tabs=int(getattr(args, "max_concurrency", 4) or 4),
                    strict_ambiguity=bool(getattr(args, "strict_selectors", False)),
                    isolate_failures=bool(getattr(args, "isolate_failures", False)),
                )
            )
            if not batch["snapshots"]:
                raise CDPError("All selected tabs failed to capture.")
            surviving_labels = [it["label"] for it in batch["items"] if it["ok"] and it["snapshot"] is not None]
            matrix = synthesize_tabs(
                batch["snapshots"],
                labels=surviving_labels,
                criteria=list(args.criteria or []) or None,
                failed_tabs=batch["failed_tabs"],
                telemetry=batch["telemetry"],
            )
            if batch["ambiguity_warnings"]:
                matrix["ambiguity_warnings"] = batch["ambiguity_warnings"]
            return _write_synthesis_outputs(
                args,
                matrix,
                batch["snapshots"],
                metadata={"endpoint": endpoint, "selectors": list(args.targets), "mode": "live_synthesize"},
            )
        if args.command == "synthesize-files":
            snapshots = [_load_snapshot_file(str(p)) for p in args.files]
            labels = [Path(p).stem for p in args.files]
            matrix = synthesize_tabs(snapshots, labels=labels, criteria=list(args.criteria or []) or None)
            return _write_synthesis_outputs(
                args,
                matrix,
                snapshots,
                metadata={"mode": "offline_synthesize_files", "source_files": [Path(p).name for p in args.files]},
            )
        if args.command == "validate-tables":
            return _handle_validate_tables(args)
        if args.command == "merkle-proof":
            proof = build_merkle_proof(args.bundle, args.member_path)
            if args.output:
                _write_json(args.output, proof)
            _print_json(proof)
            return EXIT_OK
        if args.command == "verify-proof":
            proof = json.loads(Path(args.proof).expanduser().read_text(encoding="utf-8-sig"))
            file_bytes = Path(args.file).expanduser().read_bytes() if args.file else None
            res = verify_merkle_proof(proof, file_bytes=file_bytes, expected_merkle_root=args.expected_root or None)
            _print_json(res)
            return EXIT_OK if res.get("ok") else EXIT_ERROR
        if args.command == "watch-bundles":
            return _handle_watch_bundles(args)
        if args.command == "verify-bundle":
            result = verify_bundle(
                args.bundle,
                expected_sha256=args.expected_sha256 or None,
                hmac_key=_hmac_key_from_args(args),
                require_hmac=bool(args.require_hmac),
            )
            if args.json:
                _print_json(result)
            else:
                status = "OK" if result["ok"] else "FAILED"
                print(f"Verify: {status}  archive_sha256={result['archive_sha256']}")
                print(f"Manifest SHA-256: {result['manifest_sha256']}")
                print(f"Merkle root:      {result['merkle_root_sha256']}")
                print(f"Content bundle:   {result['content_bundle_sha256']}")
                print(f"HMAC:             {result['hmac_status']}")
                print(f"Files checked:    {result['files_checked']}")
                if result["errors"]:
                    print("Errors:")
                    for err in result["errors"]:
                        print(f"  - {err}")
            return EXIT_OK if result["ok"] else EXIT_ERROR
        if args.command == "inspect-bundle":
            result = inspect_bundle(args.bundle)
            _print_json(result)
            return EXIT_OK if result.get("ok") else EXIT_ERROR
        if args.command == "env-audit":
            endpoint = resolve_endpoint(args.endpoint)
            redactor = Redactor(enabled=not bool(args.no_redact), level=str(args.redact_level))
            result = asyncio.run(
                capture_environment_audits(
                    endpoint,
                    selectors=list(args.targets) or None,
                    timeout=float(args.timeout),
                    redactor=redactor,
                )
            )
            if args.output:
                _write_json(args.output, result)
            if args.bundle:
                result["bundle"] = build_bundle(
                    result,
                    [],
                    output_path=args.bundle,
                    metadata={"mode": "env_audit", "endpoint": endpoint},
                    hmac_key=_hmac_key_from_args(args),
                )
            _print_json(result)
            flagged = any(
                a["challenge_gate"]["detected"] or a["posture"] in ("challenge_gated", "security_warning")
                for a in result.get("audits") or []
            )
            return EXIT_DIFF if (args.fail_on_exposure and flagged) else EXIT_OK
        if args.command == "runtime":
            endpoint = resolve_endpoint(args.endpoint)
            redactor = Redactor(enabled=not bool(args.no_redact), level=str(args.redact_level))
            result = asyncio.run(
                capture_runtime_audit(
                    endpoint,
                    selector=str(args.target),
                    duration_ms=max(0, int(args.duration_ms)),
                    include_heap=not bool(args.no_heap),
                    prototypes=list(args.prototype) or None,
                    search_query=str(args.search or ""),
                    timeout=float(args.timeout),
                    redactor=redactor,
                )
            )
            if args.output:
                _write_json(args.output, result)
            if args.bundle:
                result["bundle"] = build_bundle(
                    result,
                    [],
                    output_path=args.bundle,
                    metadata={"mode": "runtime_audit", "endpoint": endpoint},
                    hmac_key=_hmac_key_from_args(args),
                )
            _print_json(result)
            return EXIT_OK
        if args.command == "agent":
            endpoint = resolve_endpoint(args.endpoint)
            redactor = Redactor(enabled=not bool(args.no_redact), level=str(args.redact_level))
            llm_planner = (
                LocalLLMPlanner(
                    args.llm_endpoint,
                    model=str(args.llm_model),
                    api_key_env=str(args.llm_api_key_env),
                    allow_remote_endpoint=bool(args.allow_remote_llm),
                    max_steps=int(args.max_steps),
                )
                if str(args.llm_endpoint or "").strip()
                else None
            )
            runner = BrowserAgentRunner(
                allow_interaction=bool(args.allow_interaction),
                allowed_domains=list(args.allow_domain or []),
                max_steps=int(args.max_steps),
                wpm=float(args.wpm),
                seed=args.seed,
                redactor=redactor,
                llm_planner=llm_planner,
            )
            result = asyncio.run(
                runner.run(
                    endpoint,
                    args.prompt,
                    target_selector=str(args.target),
                    timeout=float(args.timeout),
                    bundle_path=str(args.bundle or ""),
                    hmac_key=_hmac_key_from_args(args),
                )
            )
            if args.output:
                _write_json(args.output, result)
            _print_json(result)
            return EXIT_OK if result.get("ok") else EXIT_ERROR
    except (CDPError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return EXIT_ERROR
    parser.print_help()
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
