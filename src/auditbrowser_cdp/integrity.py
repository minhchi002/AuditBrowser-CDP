"""Low-overhead real-time audit bundle integrity monitor and background daemon."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from auditbrowser_cdp.bundle import verify_bundle


def _stat_tuple(path: Path) -> tuple[int, int, bool, int]:
    st = path.stat()
    sidecar = Path(str(path) + ".sha256")
    sc_exists = sidecar.is_file()
    sc_mtime = sidecar.stat().st_mtime_ns if sc_exists else 0
    return (int(st.st_size), int(st.st_mtime_ns), sc_exists, int(sc_mtime))


class BundleIntegrityMonitor:
    """Monitors audit bundles without modifying, moving, or deleting any watched file.

    Uses `(size, mtime_ns, sidecar_exists, sidecar_mtime_ns)` fast-path checks between
    periodic deep verifications (`deep_verify_interval_sec`), running full `verify_bundle()`
    immediately whenever a file appears, changes, or exceeds the deep-check interval.
    """

    def __init__(
        self,
        watch_path: str | os.PathLike[str],
        *,
        patterns: tuple[str, ...] = ("*.abzip", "*.zip"),
        recursive: bool = False,
        hmac_key: bytes | str | None = None,
        require_hmac: bool = False,
        deep_verify_interval_sec: float = 30.0,
        baseline_path: str | os.PathLike[str] | None = None,
        events_jsonl_path: str | os.PathLike[str] | None = None,
    ) -> None:
        self.watch_path = Path(watch_path).expanduser().resolve()
        self.patterns = tuple(patterns or ("*.abzip", "*.zip"))
        self.recursive = bool(recursive)
        self._hmac_key = hmac_key
        self.require_hmac = bool(require_hmac)
        self.deep_verify_interval_sec = max(0.0, float(deep_verify_interval_sec))
        self.baseline_path = Path(baseline_path).expanduser() if baseline_path else None
        self.events_jsonl_path = Path(events_jsonl_path).expanduser() if events_jsonl_path else None
        self._lock = threading.Lock()
        self._baseline: dict[str, dict[str, Any]] = {}
        self._last_deep_mono: dict[str, float] = {}
        self._last_stat: dict[str, tuple[int, int, bool, int]] = {}
        self._last_alert_sig: dict[str, str] = {}
        self._baseline_load_error = ""
        if self.baseline_path and self.baseline_path.is_file():
            self._load_baseline()

    def _discover_files(self) -> list[Path]:
        if self.watch_path.is_file():
            return [self.watch_path]
        if not self.watch_path.is_dir():
            return []
        found: dict[str, Path] = {}
        for pattern in self.patterns:
            iterator = self.watch_path.rglob(pattern) if self.recursive else self.watch_path.glob(pattern)
            for candidate in iterator:
                if candidate.is_file():
                    found[str(candidate.resolve())] = candidate.resolve()
        return [found[k] for k in sorted(found)]

    def _load_baseline(self) -> None:
        assert self.baseline_path is not None
        try:
            data = json.loads(self.baseline_path.read_text(encoding="utf-8-sig"))
            entries = data.get("files") if isinstance(data, dict) else None
            if isinstance(entries, dict):
                self._baseline = {str(k): dict(v) for k, v in entries.items() if isinstance(v, dict)}
                self._baseline_load_error = ""
            else:
                self._baseline = {}
                self._baseline_load_error = f"Failed to parse baseline file: {self.baseline_path}"
        except Exception:
            self._baseline = {}
            self._baseline_load_error = f"Failed to parse baseline file: {self.baseline_path}"

    def _save_baseline(self) -> None:
        if self.baseline_path is None:
            return
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "watch_path": str(self.watch_path),
            "updated_at": time.time(),
            "files": self._baseline,
        }
        tmp = self.baseline_path.with_suffix(self.baseline_path.suffix + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.baseline_path)

    def _append_event(self, event: dict[str, Any]) -> None:
        if self.events_jsonl_path is None:
            return
        self.events_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n"
        with self.events_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(line)

    def _make_event(
        self,
        event_type: str,
        path: str,
        *,
        severity: str,
        message: str,
        verify_result: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        evt: dict[str, Any] = {
            "timestamp": time.time(),
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": event_type,
            "severity": severity,
            "path": path,
            "message": message,
        }
        if verify_result is not None:
            evt["archive_sha256"] = str(verify_result.get("archive_sha256") or "")
            evt["merkle_root_sha256"] = str(verify_result.get("merkle_root_sha256") or "")
            evt["manifest_sha256"] = str(verify_result.get("manifest_sha256") or "")
            evt["hmac_status"] = str(verify_result.get("hmac_status") or "not_present")
            evt["errors"] = list(verify_result.get("errors") or [])
            if verify_result.get("tampered_chunks"):
                evt["tampered_chunks"] = dict(verify_result["tampered_chunks"])
        if extra:
            evt.update(extra)
        return evt

    def establish_baseline(self) -> dict[str, Any]:
        """Verify all watched bundles and record their initial baseline fingerprints."""
        with self._lock:
            now_mono = time.monotonic()
            files = self._discover_files()
            new_baseline: dict[str, dict[str, Any]] = {}
            alerts: list[dict[str, Any]] = []
            for path in files:
                key = str(path)
                res = verify_bundle(path, hmac_key=self._hmac_key, require_hmac=self.require_hmac)
                try:
                    st = _stat_tuple(path)
                except OSError:
                    continue
                self._last_stat[key] = st
                self._last_deep_mono[key] = now_mono
                new_baseline[key] = {
                    "archive_sha256": str(res.get("archive_sha256") or ""),
                    "merkle_root_sha256": str(res.get("merkle_root_sha256") or ""),
                    "manifest_sha256": str(res.get("manifest_sha256") or ""),
                    "audit_id": str(res.get("audit_id") or ""),
                    "sidecar_present": st[2],
                    "valid": bool(res.get("ok")),
                }
                if not res.get("ok"):
                    evt = self._make_event(
                        "bundle_tampered",
                        key,
                        severity="critical",
                        message="Bundle failed integrity verification during baseline.",
                        verify_result=res,
                    )
                    alerts.append(evt)
                    self._append_event(evt)
            self._baseline = new_baseline
            self._baseline_load_error = ""
            self._last_alert_sig.clear()
            self._save_baseline()
            return {
                "ok": len(alerts) == 0,
                "files_baselined": len(new_baseline),
                "alert_count": len(alerts),
                "alerts": alerts,
            }

    def scan_once(self, *, force_deep: bool = False) -> dict[str, Any]:
        """Run one non-destructive integrity check across all watched bundles."""
        with self._lock:
            now_mono = time.monotonic()
            files = self._discover_files()
            current_paths = {str(p): p for p in files}
            events: list[dict[str, Any]] = []
            alerts: list[dict[str, Any]] = []
            deep_checks = 0
            baseline_dirty = False

            def emit(evt: dict[str, Any], *, is_alert: bool, dedupe_key: str = "") -> None:
                sig = f"{evt['event_type']}|{evt.get('archive_sha256', '')}|{','.join(evt.get('errors') or [])}"
                if dedupe_key and is_alert and self._last_alert_sig.get(dedupe_key) == sig:
                    return
                if dedupe_key and is_alert:
                    self._last_alert_sig[dedupe_key] = sig
                events.append(evt)
                if is_alert:
                    alerts.append(evt)
                self._append_event(evt)

            if self._baseline_load_error:
                emit(
                    self._make_event(
                        "baseline_corrupted",
                        str(self.baseline_path or ""),
                        severity="critical",
                        message=self._baseline_load_error,
                    ),
                    is_alert=True,
                    dedupe_key="__baseline__",
                )

            # Check for deleted bundles.
            for known_key in sorted(list(self._baseline.keys())):
                if known_key not in current_paths:
                    base_entry = self._baseline[known_key]
                    if not base_entry.get("deleted_reported"):
                        evt = self._make_event(
                            "bundle_deleted",
                            known_key,
                            severity="critical",
                            message="Watched audit bundle was deleted or moved.",
                            extra={"previous_archive_sha256": str(base_entry.get("archive_sha256") or "")},
                        )
                        emit(evt, is_alert=True, dedupe_key=known_key)
                        base_entry["deleted_reported"] = True
                        baseline_dirty = True

            # Check present bundles.
            for key, path in sorted(current_paths.items()):
                try:
                    st = _stat_tuple(path)
                except OSError:
                    continue
                is_new = key not in self._baseline
                prev_stat = self._last_stat.get(key)
                last_deep = self._last_deep_mono.get(key, -1e9)
                due_deep = (
                    force_deep
                    or is_new
                    or prev_stat is None
                    or st != prev_stat
                    or (self.deep_verify_interval_sec > 0 and (now_mono - last_deep) >= self.deep_verify_interval_sec)
                )
                if not due_deep:
                    continue

                deep_checks += 1
                self._last_stat[key] = st
                self._last_deep_mono[key] = now_mono
                res = verify_bundle(path, hmac_key=self._hmac_key, require_hmac=self.require_hmac)

                if is_new:
                    self._baseline[key] = {
                        "archive_sha256": str(res.get("archive_sha256") or ""),
                        "merkle_root_sha256": str(res.get("merkle_root_sha256") or ""),
                        "manifest_sha256": str(res.get("manifest_sha256") or ""),
                        "audit_id": str(res.get("audit_id") or ""),
                        "sidecar_present": st[2],
                        "valid": bool(res.get("ok")),
                    }
                    baseline_dirty = True
                    if res.get("ok"):
                        emit(
                            self._make_event(
                                "bundle_added",
                                key,
                                severity="info",
                                message="New valid audit bundle detected.",
                                verify_result=res,
                            ),
                            is_alert=False,
                        )
                    else:
                        emit(
                            self._make_event(
                                "bundle_tampered",
                                key,
                                severity="critical",
                                message="New audit bundle failed integrity verification.",
                                verify_result=res,
                            ),
                            is_alert=True,
                            dedupe_key=key,
                        )
                    continue

                base = self._baseline[key]
                base.pop("deleted_reported", None)
                errors = list(res.get("errors") or [])
                sidecar_missing = bool(base.get("sidecar_present")) and not st[2]
                sidecar_bad = any("sidecar .sha256" in err for err in errors)
                non_sidecar_errors = [err for err in errors if "sidecar .sha256" not in err]

                if non_sidecar_errors:
                    emit(
                        self._make_event(
                            "bundle_tampered",
                            key,
                            severity="critical",
                            message="Audit bundle failed integrity verification.",
                            verify_result=res,
                        ),
                        is_alert=True,
                        dedupe_key=key,
                    )
                elif sidecar_bad:
                    emit(
                        self._make_event(
                            "sidecar_tampered",
                            key,
                            severity="warning",
                            message="Bundle sidecar .sha256 checksum does not match archive.",
                            verify_result=res,
                        ),
                        is_alert=True,
                        dedupe_key=key,
                    )
                elif sidecar_missing:
                    emit(
                        self._make_event(
                            "sidecar_deleted",
                            key,
                            severity="warning",
                            message="Bundle sidecar .sha256 file was removed.",
                            verify_result=res,
                        ),
                        is_alert=True,
                        dedupe_key=key,
                    )
                elif (
                    str(res.get("archive_sha256") or "") != str(base.get("archive_sha256") or "")
                    or str(res.get("merkle_root_sha256") or "") != str(base.get("merkle_root_sha256") or "")
                    or str(res.get("audit_id") or "") != str(base.get("audit_id") or "")
                ):
                    emit(
                        self._make_event(
                            "bundle_replaced",
                            key,
                            severity="critical",
                            message="Audit bundle was replaced with a different valid archive.",
                            verify_result=res,
                            extra={
                                "previous_archive_sha256": str(base.get("archive_sha256") or ""),
                                "previous_merkle_root_sha256": str(base.get("merkle_root_sha256") or ""),
                                "previous_audit_id": str(base.get("audit_id") or ""),
                            },
                        ),
                        is_alert=True,
                        dedupe_key=key,
                    )
                else:
                    self._last_alert_sig.pop(key, None)

            if baseline_dirty:
                self._save_baseline()

            return {
                "ok": len(alerts) == 0,
                "scanned_at": time.time(),
                "files_watched": len(current_paths),
                "deep_checks": deep_checks,
                "alert_count": len(alerts),
                "alerts": alerts,
                "events": events,
            }


class IntegrityWatchDaemon:
    """Low-priority background daemon thread polling `BundleIntegrityMonitor`."""

    def __init__(
        self,
        monitor: BundleIntegrityMonitor,
        *,
        poll_interval_sec: float = 2.0,
        max_alerts: int = 200,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.monitor = monitor
        self.poll_interval_sec = max(0.05, float(poll_interval_sec))
        self._alerts: deque[dict[str, Any]] = deque(maxlen=max(10, int(max_alerts)))
        self._on_alert = on_alert
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.cycles_completed = 0
        self.last_scan_at = 0.0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def alerts(self) -> list[dict[str, Any]]:
        return list(self._alerts)

    def start(self, *, establish_baseline: bool = True) -> None:
        if self.running:
            return
        if establish_baseline:
            res = self.monitor.establish_baseline()
            for alert in res.get("alerts") or []:
                self._record_alert(alert)
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="auditbrowser-integrity-daemon",
            daemon=True,
        )
        self._thread.start()

    def _record_alert(self, alert: dict[str, Any]) -> None:
        self._alerts.append(alert)
        if self._on_alert is not None:
            try:
                self._on_alert(alert)
            except Exception:
                pass

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval_sec):
            try:
                res = self.monitor.scan_once()
                self.cycles_completed += 1
                self.last_scan_at = float(res.get("scanned_at") or time.time())
                for alert in res.get("alerts") or []:
                    self._record_alert(alert)
            except Exception:
                pass

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(0.2, float(timeout)))
        self._thread = None
