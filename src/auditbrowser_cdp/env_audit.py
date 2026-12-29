"""Read-only browser environment, automation-surface, and challenge-gate auditing.

This module passively inspects browser properties (navigator signals, UA/platform
consistency, window dimensions, WebGL summary, HTTPS/CSP posture, and CAPTCHA/bot
challenge widgets) without spoofing fingerprints, patching globals, or bypassing gates.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from auditbrowser_cdp.cdp import (
    CDPSession,
    TabInfo,
    WebSocketCDPSession,
    discover_tabs,
    select_tabs_detailed,
)
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.structured import SAFE_ENV_AUDIT_JS

__all__ = [
    "SAFE_ENV_AUDIT_JS",
    "analyze_environment",
    "audit_tab_environment",
    "capture_environment_audits",
    "detect_challenge_gate",
]


def detect_challenge_gate(raw_env: dict[str, Any]) -> dict[str, Any]:
    """Detect visible CAPTCHA or anti-bot challenge gates and instruct callers to halt."""
    env = raw_env if isinstance(raw_env, dict) else {}
    signals_raw = env.get("challenge_signals") if isinstance(env.get("challenge_signals"), dict) else {}
    providers: list[str] = []
    signals: list[str] = []

    if signals_raw.get("recaptcha_iframe"):
        providers.append("recaptcha")
        signals.append("recaptcha_iframe")
    if signals_raw.get("hcaptcha_iframe"):
        providers.append("hcaptcha")
        signals.append("hcaptcha_iframe")
    if signals_raw.get("turnstile_widget"):
        providers.append("cloudflare_turnstile")
        signals.append("turnstile_widget")
    if signals_raw.get("cf_challenge_dom"):
        if "cloudflare_challenge" not in providers:
            providers.append("cloudflare_challenge")
        signals.append("cf_challenge_dom")
    if signals_raw.get("challenge_title"):
        signals.append("challenge_title")

    return {
        "detected": bool(signals),
        "providers": providers,
        "signals": signals,
        "action_policy": "stop_and_report",
    }


def _platform_mismatch(ua: str, platform_str: str, ua_data_platform: str) -> bool:
    ua_low = ua.casefold()
    plat_low = (platform_str or "").casefold()
    uad_low = (ua_data_platform or "").casefold()
    if "windows" in ua_low and plat_low and not any(tok in plat_low for tok in ("win", "windows")):
        return True
    if "macintosh" in ua_low and plat_low and not any(tok in plat_low for tok in ("mac", "darwin")):
        return True
    if "linux" in ua_low and "android" not in ua_low and plat_low and "linux" not in plat_low:
        return True
    if plat_low and uad_low:
        p_win = "win" in plat_low
        u_win = "win" in uad_low
        p_mac = "mac" in plat_low
        u_mac = "mac" in uad_low
        if (p_win != u_win) or (p_mac != u_mac):
            return True
    return False


def analyze_environment(
    raw_env: dict[str, Any],
    *,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Produce a redacted, deterministic diagnostic report for one browser environment observation."""
    scrub = redactor or Redactor()
    env = raw_env if isinstance(raw_env, dict) else {}
    nav = env.get("navigator") if isinstance(env.get("navigator"), dict) else {}
    win = env.get("window") if isinstance(env.get("window"), dict) else {}
    webgl = env.get("webgl") if isinstance(env.get("webgl"), dict) else {}
    sec = env.get("security") if isinstance(env.get("security"), dict) else {}
    ua_data = nav.get("ua_data") if isinstance(nav.get("ua_data"), dict) else {}

    ua = str(nav.get("user_agent") or "")
    platform_str = str(nav.get("platform") or "")
    ua_data_platform = str(ua_data.get("platform") or "")
    languages = [str(x) for x in (nav.get("languages") or []) if str(x)]
    challenge = detect_challenge_gate(env)

    findings: list[dict[str, str]] = []
    exposure = 0

    def add_finding(code: str, severity: str, message: str, weight: int = 0) -> None:
        nonlocal exposure
        findings.append({"code": code, "severity": severity, "message": message})
        exposure += max(0, int(weight))

    if nav.get("webdriver"):
        add_finding(
            "webdriver_flag_exposed",
            "info",
            "navigator.webdriver is true (expected for automated browser profiles).",
            35,
        )
    if "headless" in ua.casefold():
        add_finding(
            "headless_ua_token",
            "info",
            "User-Agent contains a Headless browser identifier.",
            25,
        )
    outer_w = int(win.get("outer_width") or 0)
    outer_h = int(win.get("outer_height") or 0)
    if outer_w == 0 or outer_h == 0:
        add_finding(
            "zero_outer_dimensions",
            "warning",
            "window.outerWidth or outerHeight is 0 (headless or minimized surface).",
            15,
        )
    if _platform_mismatch(ua, platform_str, ua_data_platform):
        add_finding(
            "ua_platform_mismatch",
            "warning",
            "User-Agent string conflicts with navigator.platform or userAgentData.platform.",
            15,
        )
    if not languages:
        add_finding(
            "empty_languages",
            "warning",
            "navigator.languages is empty.",
            10,
        )
    is_chromium_ua = any(tok in ua.casefold() for tok in ("chrome/", "chromium/", "edg/"))
    if is_chromium_ua and not win.get("has_chrome_object"):
        add_finding(
            "missing_chrome_object_on_chromium_ua",
            "warning",
            "Chromium User-Agent reported while window.chrome is absent.",
            10,
        )
    protocol = str(sec.get("protocol") or "").casefold()
    pw_count = int(sec.get("password_field_count") or 0)
    insecure_pw = pw_count > 0 and not sec.get("is_secure_context", True) and protocol == "http:"
    if insecure_pw:
        add_finding(
            "insecure_password_form",
            "high",
            f"Page exposes {pw_count} password input(s) over an insecure HTTP context.",
            0,
        )
    if challenge["detected"]:
        add_finding(
            "challenge_gate_present",
            "warning",
            f"Anti-bot/CAPTCHA gate detected ({', '.join(challenge['providers']) or 'challenge_title'}); stop and let a human complete it.",
            0,
        )

    score = min(100, exposure)
    if challenge["detected"]:
        posture = "challenge_gated"
    elif insecure_pw:
        posture = "security_warning"
    elif score >= 30:
        posture = "automation_signals_exposed"
    else:
        posture = "clean_interactive_profile"

    return {
        "schema_version": 1,
        "type": "environment_audit",
        "read_only": True,
        "title": scrub.scrub_text(env.get("title"), max_len=200),
        "url": scrub.scrub_url(str(env.get("url") or "")),
        "ready_state": str(env.get("ready_state") or ""),
        "automation_exposure_score": score,
        "posture": posture,
        "challenge_gate": challenge,
        "navigator": {
            "webdriver": bool(nav.get("webdriver")),
            "user_agent": scrub.scrub_text(ua, max_len=300),
            "platform": platform_str,
            "language": str(nav.get("language") or ""),
            "languages": languages,
            "cookie_enabled": bool(nav.get("cookie_enabled", True)),
            "pdf_viewer_enabled": nav.get("pdf_viewer_enabled"),
            "hardware_concurrency": int(nav.get("hardware_concurrency") or 0),
            "device_memory": float(nav.get("device_memory") or 0),
            "max_touch_points": int(nav.get("max_touch_points") or 0),
            "plugins_count": int(nav.get("plugins_count") or 0),
            "mime_types_count": int(nav.get("mime_types_count") or 0),
            "ua_data": ua_data or None,
        },
        "window": {
            "has_chrome_object": bool(win.get("has_chrome_object")),
            "has_chrome_runtime": bool(win.get("has_chrome_runtime")),
            "outer_width": outer_w,
            "outer_height": outer_h,
            "inner_width": int(win.get("inner_width") or 0),
            "inner_height": int(win.get("inner_height") or 0),
            "device_pixel_ratio": float(win.get("device_pixel_ratio") or 1.0),
            "screen_width": int(win.get("screen_width") or 0),
            "screen_height": int(win.get("screen_height") or 0),
            "color_depth": int(win.get("color_depth") or 0),
            "timezone": str(win.get("timezone") or ""),
            "notification_permission": str(win.get("notification_permission") or ""),
            "visibility_state": str(win.get("visibility_state") or ""),
            "has_focus": bool(win.get("has_focus")),
        },
        "webgl": {
            "available": bool(webgl.get("available")),
            "vendor": scrub.scrub_text(webgl.get("vendor"), max_len=120),
            "renderer": scrub.scrub_text(webgl.get("renderer"), max_len=160),
        },
        "security": {
            "is_secure_context": bool(sec.get("is_secure_context", True)),
            "protocol": protocol,
            "csp_meta_present": bool(sec.get("csp_meta_present")),
            "referrer_policy": str(sec.get("referrer_policy") or ""),
            "cross_origin_isolated": bool(sec.get("cross_origin_isolated")),
            "iframe_count": int(sec.get("iframe_count") or 0),
            "password_field_count": pw_count,
        },
        "findings": findings,
    }


async def audit_tab_environment(
    session: CDPSession,
    tab: TabInfo | None = None,
    *,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Run a strictly read-only environment & challenge-gate audit on an open CDP session."""
    reply = await session.call(
        "Runtime.evaluate",
        {"expression": SAFE_ENV_AUDIT_JS, "returnByValue": True, "awaitPromise": False},
    )
    result_obj = reply.get("result") if isinstance(reply, dict) and isinstance(reply.get("result"), dict) else {}
    raw_val = result_obj.get("value")
    parsed: dict[str, Any] = {}
    if isinstance(raw_val, str):
        try:
            loaded = json.loads(raw_val)
            if isinstance(loaded, dict):
                parsed = loaded
        except json.JSONDecodeError:
            parsed = {}
    elif isinstance(raw_val, dict):
        parsed = raw_val
    report = analyze_environment(parsed, redactor=redactor)
    if tab is not None:
        report["tab_id"] = tab.id
        report["tab_uid"] = tab.tab_uid
        report["domain"] = tab.domain
    return report


async def capture_environment_audits(
    endpoint: str,
    *,
    selectors: list[str] | None = None,
    timeout: float = 20.0,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Discover tabs and run read-only environment & challenge-gate audits concurrently."""
    started = time.perf_counter()
    discovered = await asyncio.to_thread(discover_tabs, endpoint, timeout=min(timeout, 10.0))
    selection = select_tabs_detailed(discovered, selectors)
    chosen: list[TabInfo] = selection["selected"]
    scrub = redactor or Redactor()

    async def _one(tab: TabInfo) -> dict[str, Any]:
        session = WebSocketCDPSession(tab.web_socket_debugger_url, timeout=timeout)
        async with session:
            return await audit_tab_environment(session, tab, redactor=scrub)

    audits = await asyncio.gather(*(_one(tab) for tab in chosen))
    challenge_gated = sum(1 for a in audits if a["challenge_gate"]["detected"])
    max_exposure = max((int(a["automation_exposure_score"]) for a in audits), default=0)
    return {
        "schema_version": 1,
        "type": "environment_audit_batch",
        "read_only": True,
        "endpoint": endpoint,
        "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "tab_count": len(audits),
        "challenge_gated_count": challenge_gated,
        "max_exposure_score": max_exposure,
        "ambiguity_warnings": selection["ambiguity_warnings"],
        "audits": list(audits),
    }
