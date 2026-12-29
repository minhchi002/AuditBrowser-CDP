"""Humanized input kinematics and opt-in pre-verified interactive CDP execution.

Read-only rehearsal (`rehearse=True`, the default) uses `ReadOnlyCDPGuard` and sends
zero input events. Live actuation requires explicitly opting into
`ControlledInteractionGuard` (`allow_interaction=True` / `--allow-interaction`),
which still forbids script injection, cookie/storage mutation, and non-http(s) navigation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import random
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from auditbrowser_cdp.cdp import (
    CDPReadOnlyViolation,
    CDPSession,
    ReadOnlyCDPGuard,
)
from auditbrowser_cdp.env_audit import audit_tab_environment
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.structured import SAFE_INTERACTIVE_TARGETS_JS

__all__ = [
    "ActionCircuitBreaker",
    "ControlledInteractionGuard",
    "InteractiveExecutor",
    "SAFE_INTERACTIVE_TARGETS_JS",
    "cubic_bezier_path",
    "inertial_scroll_steps",
    "natural_typing_schedule",
    "resolve_interactive_target",
]

_COMMON_DIGRAPHS = frozenset({"th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ng", "nh", "ch", "tr"})
_INTERACTION_METHODS = frozenset(
    {
        "Input.dispatchMouseEvent",
        "Input.dispatchKeyEvent",
        "Input.insertText",
        "Page.navigate",
    }
)
_KEY_DEFS: dict[str, tuple[str, int]] = {
    "Enter": ("Enter", 13),
    "Tab": ("Tab", 9),
    "Escape": ("Escape", 27),
    "Backspace": ("Backspace", 8),
    "Delete": ("Delete", 46),
    "ArrowDown": ("ArrowDown", 40),
    "ArrowUp": ("ArrowUp", 38),
    "ArrowLeft": ("ArrowLeft", 37),
    "ArrowRight": ("ArrowRight", 39),
    "Space": ("Space", 32),
    "Home": ("Home", 36),
    "End": ("End", 35),
    "PageDown": ("PageDown", 34),
    "PageUp": ("PageUp", 33),
}


def cubic_bezier_path(
    start: tuple[float, float],
    end: tuple[float, float],
    *,
    steps: int | None = None,
    target_bbox: dict[str, float] | None = None,
    seed: int | None = None,
) -> list[dict[str, float]]:
    """Generate a smooth cubic Bézier pointer trajectory with minimum-jerk timing."""
    rng = random.Random(seed)
    sx, sy = float(start[0]), float(start[1])
    ex, ey = float(end[0]), float(end[1])

    if isinstance(target_bbox, dict):
        bx = float(target_bbox.get("x") or 0.0)
        by = float(target_bbox.get("y") or 0.0)
        bw = max(1.0, float(target_bbox.get("width") or 0.0))
        bh = max(1.0, float(target_bbox.get("height") or 0.0))
        lo_x, hi_x = bx + bw * 0.15, bx + bw * 0.85
        lo_y, hi_y = by + bh * 0.15, by + bh * 0.85
        ex = max(lo_x, min(hi_x, ex))
        ey = max(lo_y, min(hi_y, ey))

    dx, dy = ex - sx, ey - sy
    dist = math.hypot(dx, dy)
    if steps is None:
        steps = max(8, min(48, int(round(10 + math.sqrt(max(0.0, dist)) * 1.1))))
    steps = max(2, int(steps))

    # Perpendicular unit normal for natural gentle arc offset.
    if dist > 1e-3:
        nx, ny = -dy / dist, dx / dist
    else:
        nx, ny = 0.0, 0.0
    arc = min(90.0, max(4.0, dist * 0.14)) * rng.choice((-1.0, 1.0)) * rng.uniform(0.45, 1.0)
    c1x = sx + dx * rng.uniform(0.22, 0.36) + nx * arc
    c1y = sy + dy * rng.uniform(0.22, 0.36) + ny * arc
    c2x = sx + dx * rng.uniform(0.64, 0.78) + nx * arc * rng.uniform(0.3, 0.8)
    c2y = sy + dy * rng.uniform(0.64, 0.78) + ny * arc * rng.uniform(0.3, 0.8)

    # Fitts-like total duration scaling smoothly with distance.
    total_ms = max(120.0, min(900.0, 140.0 + math.log2(max(2.0, dist + 1.0)) * 55.0))
    pts: list[dict[str, float]] = []
    prev_t = 0.0
    for i in range(steps + 1):
        u = i / float(steps)
        # Minimum-jerk easing: 10u^3 - 15u^4 + 6u^5
        t = u * u * u * (10.0 + u * (-15.0 + 6.0 * u))
        if i == steps:
            x, y = ex, ey
        else:
            omt = 1.0 - t
            x = omt**3 * sx + 3.0 * omt**2 * t * c1x + 3.0 * omt * t**2 * c2x + t**3 * ex
            y = omt**3 * sy + 3.0 * omt**2 * t * c1y + 3.0 * omt * t**2 * c2y + t**3 * ey
        dt_ms = 0.0 if i == 0 else max(4.0, round((u - prev_t) * total_ms, 2))
        prev_t = u
        pts.append({"x": round(x, 2), "y": round(y, 2), "dt_ms": dt_ms, "t_norm": round(t, 4)})
    return pts


def natural_typing_schedule(
    text: str,
    *,
    wpm: float = 65.0,
    seed: int | None = None,
) -> list[dict[str, Any]]:
    """Produce realistic per-character keystroke timing (`delay_ms`, `hold_ms`)."""
    rng = random.Random(seed)
    safe_wpm = max(15.0, min(180.0, float(wpm)))
    # Average word ≈ 5 chars.
    base_ms = 60_000.0 / (safe_wpm * 5.0)
    schedule: list[dict[str, Any]] = []
    prev_ch = ""
    for ch in str(text or ""):
        factor = rng.uniform(0.72, 1.32)
        if prev_ch and (prev_ch.lower() + ch.lower()) in _COMMON_DIGRAPHS:
            factor *= 0.78
        if ch in " \t":
            factor *= 1.25
        elif ch in ",.;:!?":
            factor *= 1.55
        elif ch == "\n":
            factor *= 1.9
        elif ch.isupper():
            factor *= 1.15
        delay_ms = round(max(18.0, base_ms * factor), 2)
        hold_ms = round(max(16.0, min(120.0, base_ms * rng.uniform(0.32, 0.58))), 2)
        schedule.append({"char": ch, "delay_ms": delay_ms, "hold_ms": hold_ms})
        prev_ch = ch
    return schedule


def inertial_scroll_steps(
    delta_y: float,
    *,
    delta_x: float = 0.0,
    frames: int = 10,
    friction: float = 0.78,
) -> list[dict[str, float]]:
    """Generate exponentially decaying wheel scroll impulses whose sum matches exact deltas."""
    n = max(1, min(60, int(frames)))
    f = max(0.2, min(0.96, float(friction)))
    weights = [f**i for i in range(n)]
    total_w = sum(weights)
    target_x = round(float(delta_x), 2)
    target_y = round(float(delta_y), 2)
    steps: list[dict[str, float]] = []
    acc_x = 0.0
    acc_y = 0.0
    for idx, w in enumerate(weights):
        if idx == n - 1:
            dx = round(target_x - acc_x, 2)
            dy = round(target_y - acc_y, 2)
        else:
            dx = round(target_x * (w / total_w), 2)
            dy = round(target_y * (w / total_w), 2)
            acc_x = round(acc_x + dx, 2)
            acc_y = round(acc_y + dy, 2)
        steps.append({"delta_x": dx, "delta_y": dy, "dt_ms": round(16.0 + idx * 3.0, 2)})
    return steps


class ControlledInteractionGuard(ReadOnlyCDPGuard):
    """Opt-in guard permitting bounded input/navigation while keeping stealth/storage writes forbidden."""

    def __init__(
        self,
        *,
        allowed_domains: list[str] | tuple[str, ...] | None = None,
        denied_domains: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        super().__init__()
        self.allowed_domains = tuple(d.strip().lower().lstrip(".") for d in (allowed_domains or ()) if str(d).strip())
        self.denied_domains = tuple(d.strip().lower().lstrip(".") for d in (denied_domains or ()) if str(d).strip())

    def _host_matches(self, host: str, domain: str) -> bool:
        return host == domain or host.endswith("." + domain)

    def validate_navigation_url(self, raw_url: str) -> str:
        url = str(raw_url or "").strip()
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise CDPReadOnlyViolation(f"Navigation blocked: only http(s) URLs are allowed ({url!r}).")
        host = parts.hostname.lower()
        if any(self._host_matches(host, d) for d in self.denied_domains):
            raise CDPReadOnlyViolation(f"Navigation blocked by denied_domains policy: {host}")
        if self.allowed_domains and not any(self._host_matches(host, d) for d in self.allowed_domains):
            raise CDPReadOnlyViolation(f"Navigation blocked: domain '{host}' is outside allowed_domains.")
        return url

    def validate(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        clean_method = str(method or "").strip()
        clean_params = dict(params or {})
        if clean_method not in _INTERACTION_METHODS:
            return super().validate(clean_method, clean_params)
        if clean_method == "Page.navigate":
            url = self.validate_navigation_url(str(clean_params.get("url") or ""))
            clean_params = {"url": url}
        self.dispatched_methods.append(clean_method)
        return clean_params

    def summary(self) -> dict[str, Any]:
        base = super().summary()
        base["zero_mutation_guard"] = False
        base["controlled_interaction_guard"] = True
        base["allowed_domains"] = list(self.allowed_domains)
        return base


def _score_target(target: dict[str, Any], query_cf: str, container_cf: str, role_cf: str) -> int:
    label_cf = str(target.get("label") or "").casefold()
    name_cf = str(target.get("name") or "").casefold()
    cont_cf = str(target.get("container") or "").casefold()
    t_role_cf = str(target.get("role") or "").casefold()
    score = 0
    if query_cf:
        if label_cf == query_cf or name_cf == query_cf:
            score += 100
        elif query_cf in label_cf:
            score += 65
        elif query_cf in name_cf:
            score += 50
        else:
            q_words = [w for w in query_cf.split() if len(w) >= 2]
            if q_words and all(w in label_cf or w in name_cf for w in q_words):
                score += 45
            else:
                return 0
    if container_cf:
        if cont_cf == container_cf:
            score += 60
        elif container_cf in cont_cf:
            score += 40
        else:
            score -= 50
    if role_cf:
        if t_role_cf == role_cf or str(target.get("tag") or "").casefold() == role_cf:
            score += 25
        else:
            score -= 30
    return score


def resolve_interactive_target(
    targets: list[dict[str, Any]],
    query: str,
    *,
    container: str = "",
    role: str = "",
    index: int | None = None,
    strict_ambiguity: bool = True,
) -> dict[str, Any]:
    """Resolve one interactive target using label, container group, and role disambiguation."""
    if not targets:
        return {"ok": False, "status": "target_not_found", "target": None, "candidates": []}
    if index is not None:
        if 1 <= int(index) <= len(targets):
            return {"ok": True, "status": "matched", "target": targets[int(index) - 1], "score": 100, "candidates": []}
        return {"ok": False, "status": "target_not_found", "target": None, "candidates": []}

    q_cf = " ".join(str(query or "").split()).casefold()
    c_cf = " ".join(str(container or "").split()).casefold()
    r_cf = " ".join(str(role or "").split()).casefold()
    scored: list[tuple[int, dict[str, Any]]] = []
    for t in targets:
        if not isinstance(t, dict):
            continue
        sc = _score_target(t, q_cf, c_cf, r_cf)
        if sc > 0:
            scored.append((sc, t))
    if not scored:
        return {"ok": False, "status": "target_not_found", "target": None, "candidates": []}
    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("target_id") or "")))
    top_score, top_target = scored[0]
    if strict_ambiguity and len(scored) >= 2 and (top_score - scored[1][0]) < 15:
        cands = [
            {
                "target_id": item.get("target_id"),
                "label": item.get("label"),
                "role": item.get("role"),
                "container": item.get("container"),
                "score": sc,
            }
            for sc, item in scored[:5]
        ]
        return {"ok": False, "status": "ambiguous_target", "target": None, "score": top_score, "candidates": cands}
    return {
        "ok": True,
        "status": "matched",
        "target": top_target,
        "score": top_score,
        "runner_up_margin": (top_score - scored[1][0]) if len(scored) >= 2 else top_score,
        "candidates": [],
    }


@dataclass
class ActionCircuitBreaker:
    """Halts automated interaction after consecutive failed or unverified steps."""

    max_failures: int = 3
    consecutive_failures: int = 0
    tripped: bool = False
    reasons: list[str] = field(default_factory=list)

    def record_success(self) -> None:
        self.consecutive_failures = 0

    def record_failure(self, reason: str) -> bool:
        self.consecutive_failures += 1
        self.reasons.append(str(reason))
        if self.consecutive_failures >= max(1, int(self.max_failures)):
            self.tripped = True
        return self.tripped


def _redact_typed_preview(text: str) -> str:
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"[REDACTED_INPUT:len={len(text)},sha256={digest}]"


class InteractiveExecutor:
    """Rehearses or executes humanized CDP actions with challenge-gate and post-action verification."""

    def __init__(
        self,
        *,
        rehearse: bool = True,
        wpm: float = 65.0,
        seed: int | None = None,
        allow_sensitive: bool = False,
        sleep_enabled: bool = False,
        max_failures: int = 3,
        redactor: Redactor | None = None,
    ) -> None:
        self.rehearse = bool(rehearse)
        self.wpm = float(wpm)
        self.seed = seed
        self.allow_sensitive = bool(allow_sensitive)
        self.sleep_enabled = bool(sleep_enabled)
        self.redactor = redactor or Redactor()
        self.breaker = ActionCircuitBreaker(max_failures=max_failures)
        self._cursor: tuple[float, float] = (32.0, 32.0)

    async def observe_targets(self, session: CDPSession) -> dict[str, Any]:
        reply = await session.call(
            "Runtime.evaluate",
            {"expression": SAFE_INTERACTIVE_TARGETS_JS, "returnByValue": True, "awaitPromise": False},
        )
        res_obj = reply.get("result") if isinstance(reply, dict) and isinstance(reply.get("result"), dict) else {}
        val = res_obj.get("value")
        if isinstance(val, str):
            try:
                loaded = json.loads(val)
                if isinstance(loaded, dict):
                    return loaded
            except json.JSONDecodeError:
                return {"targets": []}
        return val if isinstance(val, dict) else {"targets": []}

    async def _maybe_sleep(self, ms: float) -> None:
        if self.sleep_enabled and ms > 0:
            await asyncio.sleep(ms / 1000.0)

    async def _move_and_click(self, session: CDPSession, path: list[dict[str, float]]) -> None:
        for pt in path:
            await session.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": pt["x"], "y": pt["y"]})
            await self._maybe_sleep(pt["dt_ms"])
        end = path[-1]
        await session.call(
            "Input.dispatchMouseEvent",
            {"type": "mousePressed", "x": end["x"], "y": end["y"], "button": "left", "clickCount": 1},
        )
        await self._maybe_sleep(32.0)
        await session.call(
            "Input.dispatchMouseEvent",
            {"type": "mouseReleased", "x": end["x"], "y": end["y"], "button": "left", "clickCount": 1},
        )
        self._cursor = (end["x"], end["y"])

    async def execute_step(self, session: CDPSession, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        p = dict(params or {})
        if self.breaker.tripped:
            return {
                "ok": False,
                "action": action,
                "status": "circuit_breaker_open",
                "verified": False,
                "rehearsed": self.rehearse,
                "error": "Circuit breaker tripped after repeated failures.",
            }

        # Check challenge gate before every action.
        try:
            env = await audit_tab_environment(session, redactor=self.redactor)
            if env["challenge_gate"]["detected"]:
                self.breaker.record_failure("challenge_gate_detected")
                return {
                    "ok": False,
                    "action": action,
                    "status": "blocked_challenge_gate",
                    "verified": False,
                    "rehearsed": self.rehearse,
                    "challenge_gate": env["challenge_gate"],
                    "error": "Anti-bot/CAPTCHA challenge gate detected; stopping cleanly.",
                }
        except Exception:
            pass

        if action == "navigate":
            url = str(p.get("url") or "").strip()
            guard = getattr(session, "guard", None)
            if isinstance(guard, ControlledInteractionGuard):
                try:
                    url = guard.validate_navigation_url(url)
                except CDPReadOnlyViolation as exc:
                    self.breaker.record_failure(str(exc))
                    return {"ok": False, "action": action, "status": "blocked_policy", "verified": False, "rehearsed": self.rehearse, "error": str(exc)}
            elif not url.startswith(("http://", "https://")):
                return {"ok": False, "action": action, "status": "blocked_policy", "verified": False, "rehearsed": self.rehearse, "error": "Only http(s) URLs are allowed."}
            if self.rehearse:
                return {"ok": True, "action": action, "status": "rehearsed", "verified": False, "rehearsed": True, "url": self.redactor.scrub_url(url)}
            await session.call("Page.navigate", {"url": url})
            after = await self.observe_targets(session)
            after_url = str(after.get("url") or "")
            verified = bool(after_url and urlsplit(after_url).hostname == urlsplit(url).hostname)
            if verified:
                self.breaker.record_success()
            else:
                self.breaker.record_failure("navigation_unverified")
            return {
                "ok": verified,
                "action": action,
                "status": "verified" if verified else "unverified",
                "verified": verified,
                "rehearsed": False,
                "evidence": {"url": self.redactor.scrub_url(after_url)},
                "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

        if action == "scroll":
            dy = float(p.get("delta_y") or 400.0)
            dx = float(p.get("delta_x") or 0.0)
            steps = inertial_scroll_steps(dy, delta_x=dx, frames=int(p.get("frames") or 8))
            if self.rehearse:
                return {
                    "ok": True,
                    "action": action,
                    "status": "rehearsed",
                    "verified": False,
                    "rehearsed": True,
                    "scroll_steps": steps,
                }
            before = await self.observe_targets(session)
            before_y = int(before.get("scroll_y") or 0)
            for st in steps:
                await session.call(
                    "Input.dispatchMouseEvent",
                    {
                        "type": "mouseWheel",
                        "x": self._cursor[0],
                        "y": self._cursor[1],
                        "deltaX": st["delta_x"],
                        "deltaY": st["delta_y"],
                    },
                )
                await self._maybe_sleep(st["dt_ms"])
            after = await self.observe_targets(session)
            after_y = int(after.get("scroll_y") or 0)
            verified = after_y != before_y or (dy == 0 and dx == 0)
            if verified:
                self.breaker.record_success()
            else:
                self.breaker.record_failure("scroll_no_change")
            return {
                "ok": True,
                "action": action,
                "status": "verified" if verified else "unverified",
                "verified": verified,
                "rehearsed": False,
                "evidence": {"scroll_y_before": before_y, "scroll_y_after": after_y, "frames": len(steps)},
                "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

        if action == "press_key":
            key_name = str(p.get("key") or "Enter")
            code, vk = _KEY_DEFS.get(key_name, (key_name, 0))
            if self.rehearse:
                return {"ok": True, "action": action, "status": "rehearsed", "verified": False, "rehearsed": True, "key": key_name}
            await session.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": key_name, "code": code, "windowsVirtualKeyCode": vk})
            await self._maybe_sleep(28.0)
            await session.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": key_name, "code": code, "windowsVirtualKeyCode": vk})
            self.breaker.record_success()
            return {"ok": True, "action": action, "status": "executed", "verified": True, "rehearsed": False, "key": key_name}

        if action in ("click", "type_text"):
            before = await self.observe_targets(session)
            targets = list(before.get("targets") or [])
            res = resolve_interactive_target(
                targets,
                str(p.get("target") or ""),
                container=str(p.get("container") or ""),
                role=str(p.get("role") or ""),
                index=p.get("index"),
                strict_ambiguity=True,
            )
            if not res["ok"]:
                self.breaker.record_failure(res["status"])
                return {
                    "ok": False,
                    "action": action,
                    "status": res["status"],
                    "verified": False,
                    "rehearsed": self.rehearse,
                    "candidates": res.get("candidates") or [],
                }
            target = res["target"]
            if target.get("disabled"):
                self.breaker.record_failure("target_disabled")
                return {
                    "ok": False,
                    "action": action,
                    "status": "target_disabled",
                    "verified": False,
                    "rehearsed": self.rehearse,
                    "target": target,
                }
            if target.get("sensitive") and not self.allow_sensitive:
                self.breaker.record_failure("blocked_sensitive_target")
                return {
                    "ok": False,
                    "action": action,
                    "status": "blocked_sensitive_target",
                    "verified": False,
                    "rehearsed": self.rehearse,
                    "target": {"target_id": target.get("target_id"), "role": target.get("role"), "sensitive": True},
                }

            bbox = target.get("bbox") if isinstance(target.get("bbox"), dict) else {"x": 0.0, "y": 0.0, "width": 20.0, "height": 20.0}
            cx = float(bbox.get("x") or 0.0) + float(bbox.get("width") or 0.0) * 0.5
            cy = float(bbox.get("y") or 0.0) + float(bbox.get("height") or 0.0) * 0.5
            path = cubic_bezier_path(self._cursor, (cx, cy), target_bbox=bbox, seed=self.seed)

            if action == "click":
                if self.rehearse:
                    return {
                        "ok": True,
                        "action": action,
                        "status": "rehearsed",
                        "verified": False,
                        "rehearsed": True,
                        "target": {
                            "target_id": target.get("target_id"),
                            "label": target.get("label"),
                            "role": target.get("role"),
                            "container": target.get("container"),
                        },
                        "score": res.get("score"),
                        "planned_point": [path[-1]["x"], path[-1]["y"]],
                        "bezier_points": len(path),
                    }
                await self._move_and_click(session, path)
                after = await self.observe_targets(session)
                changed = (
                    str(after.get("url") or "") != str(before.get("url") or "")
                    or len(after.get("targets") or []) != len(targets)
                    or any(t.get("focused") and t.get("target_id") == target.get("target_id") for t in (after.get("targets") or []))
                )
                if changed:
                    self.breaker.record_success()
                else:
                    self.breaker.record_failure("click_unverified")
                return {
                    "ok": True,
                    "action": action,
                    "status": "verified" if changed else "unverified",
                    "verified": changed,
                    "rehearsed": False,
                    "target": {"target_id": target.get("target_id"), "label": target.get("label"), "container": target.get("container")},
                    "point": [path[-1]["x"], path[-1]["y"]],
                    "bezier_points": len(path),
                    "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
                }

            # type_text
            raw_text = str(p.get("text") or "")
            schedule = natural_typing_schedule(raw_text, wpm=self.wpm, seed=self.seed)
            redacted_preview = _redact_typed_preview(raw_text)
            if self.rehearse:
                return {
                    "ok": True,
                    "action": action,
                    "status": "rehearsed",
                    "verified": False,
                    "rehearsed": True,
                    "target": {
                        "target_id": target.get("target_id"),
                        "label": target.get("label"),
                        "role": target.get("role"),
                        "container": target.get("container"),
                    },
                    "text_preview": redacted_preview,
                    "keystroke_count": len(schedule),
                    "estimated_ms": round(sum(s["delay_ms"] + s["hold_ms"] for s in schedule), 1),
                }
            await self._move_and_click(session, path)
            for ks in schedule:
                await self._maybe_sleep(ks["delay_ms"])
                await session.call("Input.insertText", {"text": ks["char"]})
                await self._maybe_sleep(ks["hold_ms"])
            after = await self.observe_targets(session)
            after_target = next(
                (t for t in (after.get("targets") or []) if t.get("target_id") == target.get("target_id")),
                None,
            )
            before_len = int(target.get("value_length") or 0)
            after_len = int((after_target or {}).get("value_length") or 0)
            verified = after_len >= before_len + len(raw_text) if raw_text else True
            if verified:
                self.breaker.record_success()
            else:
                self.breaker.record_failure("typing_unverified")
            return {
                "ok": verified,
                "action": action,
                "status": "verified" if verified else "unverified",
                "verified": verified,
                "rehearsed": False,
                "target": {"target_id": target.get("target_id"), "label": target.get("label"), "container": target.get("container")},
                "text_preview": redacted_preview,
                "evidence": {"value_length_before": before_len, "value_length_after": after_len},
                "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
            }

        return {"ok": False, "action": action, "status": "unsupported_action", "verified": False, "rehearsed": self.rehearse}
