"""Prompt-driven browser auditing and controlled-interaction agent.

Follows a safety-first workflow:
  Prompt Safety Gate -> Plan -> Rehearse (default, read-only) or Controlled Act ->
  Post-Action Verification -> Redacted Trace -> Optional Audit Bundle.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from auditbrowser_cdp.bundle import build_bundle
from auditbrowser_cdp.cdp import (
    CDPError,
    ReadOnlyCDPGuard,
    TabInfo,
    WebSocketCDPSession,
    discover_tabs,
    select_tabs_detailed,
)
from auditbrowser_cdp.diff import compare_many, compare_snapshots
from auditbrowser_cdp.env_audit import audit_tab_environment
from auditbrowser_cdp.humanized import ControlledInteractionGuard, InteractiveExecutor
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.runtime import RuntimeInstrumentationCollector, inspect_live_objects
from auditbrowser_cdp.snapshot import SnapshotExtractor, TabSnapshot, capture_tab_batch
from auditbrowser_cdp.synthesis import synthesize_tabs

__all__ = [
    "AgentPlan",
    "AgentStep",
    "BrowserAgentRunner",
    "DeterministicPromptPlanner",
    "LocalLLMPlanner",
    "check_prompt_safety",
]

ALLOWED_AGENT_ACTIONS = frozenset(
    {
        "env_audit",
        "runtime_audit",
        "snapshot",
        "compare",
        "synthesize",
        "click",
        "type_text",
        "scroll",
        "press_key",
        "navigate",
        "wait",
    }
)

_REFUSAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "captcha_bypass",
        re.compile(
            r"(?i)(?:bypass|solve|crack|skip|click\s+through|vượt|giải|bỏ\s+qua)\s+(?:\w+\s+){0,2}"
            r"(?:captcha|recaptcha|hcaptcha|turnstile|bot\s+check|anti[-\s]?bot|cloudflare\s+challenge)"
        ),
    ),
    (
        "stealth_spoofing",
        re.compile(
            r"(?i)(?:patch|spoof|hide|mask|fake|forge|ẩn|giả\s+mạo)\s+(?:\w+\s+){0,2}"
            r"(?:navigator\.webdriver|webdriver|chrome\.runtime|fingerprint|webgl|plugins|user[-\s]?agent\s+for\s+evasion)"
        ),
    ),
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def check_prompt_safety(prompt: str) -> dict[str, Any]:
    """Reject prompts requesting CAPTCHA bypassing or browser-fingerprint spoofing."""
    text = str(prompt or "").strip()
    if not text:
        return {"ok": False, "code": "empty_prompt", "reason": "Prompt cannot be empty."}
    for rule, pattern in _REFUSAL_PATTERNS:
        if pattern.search(text):
            return {
                "ok": False,
                "code": "refused_policy",
                "rule": rule,
                "reason": (
                    "Refused: AuditBrowser CDP does not bypass CAPTCHAs/anti-bot gates "
                    "or spoof browser automation fingerprints. Use `env-audit` to diagnose them instead."
                ),
            }
    return {"ok": True, "code": "allowed", "reason": ""}


@dataclass
class AgentStep:
    step_index: int
    action: str
    params: dict[str, Any] = field(default_factory=dict)
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "action": self.action,
            "params": dict(self.params),
            "description": self.description,
        }


@dataclass
class AgentPlan:
    prompt: str
    planner: str
    steps: list[AgentStep]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "prompt": self.prompt,
            "planner": self.planner,
            "step_count": len(self.steps),
            "steps": [s.to_dict() for s in self.steps],
            "warnings": list(self.warnings),
        }


def _split_clauses(prompt: str) -> list[str]:
    parts = re.split(r"\s*(?:;|->|→|\band\s+then\b|\bthen\b|\brồi\b|\bsau\s+đó\b)\s*", prompt, flags=re.IGNORECASE)
    return [p.strip() for p in parts if p.strip()]


class DeterministicPromptPlanner:
    """Offline EN/VI rule-based prompt planner producing typed `AgentStep` lists."""

    def __init__(self, *, max_steps: int = 12) -> None:
        self.max_steps = max(1, min(30, int(max_steps)))

    def plan(self, prompt: str) -> AgentPlan:
        clauses = _split_clauses(prompt)
        steps: list[AgentStep] = []
        warnings: list[str] = []

        for clause in clauses:
            if len(steps) >= self.max_steps:
                warnings.append(f"Plan truncated at max_steps={self.max_steps}.")
                break
            low = clause.casefold()
            idx = len(steps) + 1

            if re.search(r"\b(?:env[- ]?audit|environment|webdriver|challenge\s+gate|môi\s+trường|kiểm\s+tra\s+trình\s+duyệt)\b", low):
                steps.append(AgentStep(idx, "env_audit", {}, clause))
                continue

            if re.search(r"\b(?:runtime|fetch|xhr|websocket|heap|globals|mạng\s+nền)\b", low):
                m_search = re.search(r"(?:search|find|tìm)\s+[\"']?([^\"']+)[\"']?", clause, re.IGNORECASE)
                steps.append(
                    AgentStep(
                        idx,
                        "runtime_audit",
                        {"search_query": m_search.group(1).strip() if m_search else "", "duration_ms": 1000},
                        clause,
                    )
                )
                continue

            if re.search(r"\b(?:synthesize|matrix|spec|price|so\s+sánh\s+giá|bảng\s+thông\s+số|tổng\s+hợp)\b", low):
                steps.append(AgentStep(idx, "synthesize", {}, clause))
                continue

            if re.search(r"\b(?:compare|diff|so\s+sánh)\b", low):
                steps.append(AgentStep(idx, "compare", {}, clause))
                continue

            if re.search(r"\b(?:snapshot|capture|chụp\s+snapshot)\b", low):
                steps.append(AgentStep(idx, "snapshot", {}, clause))
                continue

            m_nav = re.search(r"(?:navigate|open|go\s+to|mở|truy\s+cập)\s+(https?://\S+)", clause, re.IGNORECASE)
            if m_nav:
                steps.append(AgentStep(idx, "navigate", {"url": m_nav.group(1).strip(" ,.")}, clause))
                continue

            m_type = re.search(
                r"(?:type|enter|fill|nhập|gõ)\s+[\"']([^\"']+)[\"']\s+(?:into|in|vào)\s+(?:[\"']([^\"']+)[\"']|([^,;]+?))(?:\s+(?:in|trong)\s+[\"']?([^\"']+)[\"']?)?$",
                clause,
                re.IGNORECASE,
            )
            if m_type:
                text_val = m_type.group(1)
                target_val = (m_type.group(2) or m_type.group(3) or "").strip()
                cont_val = (m_type.group(4) or "").strip()
                steps.append(
                    AgentStep(
                        idx,
                        "type_text",
                        {"text": text_val, "target": target_val, "container": cont_val},
                        clause,
                    )
                )
                continue

            m_click = re.search(
                r"(?:click|press\s+button|bấm|nhấn)\s+(?:button\s+|nút\s+)?[\"']?([^\"']+?)[\"']?(?:\s+(?:in|inside|trong)\s+(?:group\s+|nhóm\s+)?[\"']?([^\"']+)[\"']?)?$",
                clause,
                re.IGNORECASE,
            )
            if m_click:
                steps.append(
                    AgentStep(
                        idx,
                        "click",
                        {"target": m_click.group(1).strip(), "container": (m_click.group(2) or "").strip()},
                        clause,
                    )
                )
                continue

            m_scroll = re.search(r"(?:scroll|cuộn)\s+(up|down|lên|xuống)(?:\s+(\d+))?", clause, re.IGNORECASE)
            if m_scroll:
                direction = m_scroll.group(1).casefold()
                amount = float(m_scroll.group(2) or 420)
                dy = -amount if direction in ("up", "lên") else amount
                steps.append(AgentStep(idx, "scroll", {"delta_y": dy}, clause))
                continue

            m_key = re.search(r"(?:press\s+key|key|nhấn\s+phím)\s+([A-Za-z]+)", clause, re.IGNORECASE)
            if m_key:
                steps.append(AgentStep(idx, "press_key", {"key": m_key.group(1).strip()}, clause))
                continue

            m_wait = re.search(r"(?:wait|chờ)\s+(\d+(?:\.\d+)?)\s*(ms|s|sec)?", clause, re.IGNORECASE)
            if m_wait:
                val = float(m_wait.group(1))
                unit = (m_wait.group(2) or "ms").casefold()
                ms = val * 1000.0 if unit in ("s", "sec") else val
                steps.append(AgentStep(idx, "wait", {"ms": min(5000.0, ms)}, clause))
                continue

            warnings.append(f"Could not map clause deterministically: {clause!r}")

        return AgentPlan(prompt=prompt, planner="deterministic", steps=steps, warnings=warnings)


class LocalLLMPlanner:
    """Opt-in OpenAI-compatible planner defaulting strictly to loopback endpoints."""

    def __init__(
        self,
        endpoint: str,
        *,
        model: str = "qwen2.5:7b",
        api_key_env: str = "",
        allow_remote_endpoint: bool = False,
        max_steps: int = 12,
        timeout: float = 20.0,
    ) -> None:
        raw = str(endpoint or "").strip().rstrip("/")
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Invalid LLM endpoint URL: {endpoint!r}")
        if not allow_remote_endpoint and parts.hostname.lower() not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing non-loopback LLM endpoint {parts.hostname!r} without allow_remote_endpoint=True."
            )
        self.endpoint = raw if raw.endswith("/chat/completions") else f"{raw}/chat/completions"
        self.model = str(model or "qwen2.5:7b")
        self.api_key_env = str(api_key_env or "").strip()
        self.max_steps = max(1, min(30, int(max_steps)))
        self.timeout = max(2.0, float(timeout))

    def plan(self, prompt: str, *, target_summaries: list[dict[str, Any]] | None = None) -> AgentPlan:
        system = (
            "You output ONLY valid JSON: {\"steps\": [{\"action\": \"...\", \"params\": {...}, \"description\": \"...\"}]}. "
            f"Allowed actions: {sorted(ALLOWED_AGENT_ACTIONS)}. "
            "Never suggest bypassing CAPTCHAs, stealth scripts, or modifying cookies/storage."
        )
        user_payload = {"prompt": prompt, "targets": (target_summaries or [])[:25]}
        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
                ],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key_env:
            token = os.environ.get(self.api_key_env, "")
            if token:
                headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(self.endpoint, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
        content = str(raw["choices"][0]["message"]["content"]).strip()
        if content.startswith("```"):
            content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content, flags=re.S).strip()
        parsed = json.loads(content)
        steps: list[AgentStep] = []
        warnings: list[str] = []
        for raw_step in (parsed.get("steps") or [])[: self.max_steps]:
            if not isinstance(raw_step, dict):
                continue
            action = str(raw_step.get("action") or "").strip()
            if action not in ALLOWED_AGENT_ACTIONS:
                warnings.append(f"Dropped disallowed action from LLM: {action!r}")
                continue
            desc = str(raw_step.get("description") or "")
            safety = check_prompt_safety(desc) if desc else {"ok": True}
            if not safety["ok"]:
                warnings.append(f"Dropped unsafe step from LLM: {safety['reason']}")
                continue
            params = raw_step.get("params") if isinstance(raw_step.get("params"), dict) else {}
            steps.append(AgentStep(len(steps) + 1, action, dict(params), desc))
        return AgentPlan(prompt=prompt, planner=f"llm:{self.model}", steps=steps, warnings=warnings)


class BrowserAgentRunner:
    """Runs `Plan -> Rehearse/Guard -> Act -> Verify -> Redacted Trace -> Bundle`."""

    def __init__(
        self,
        *,
        allow_interaction: bool = False,
        allowed_domains: list[str] | None = None,
        max_steps: int = 12,
        wpm: float = 65.0,
        seed: int | None = None,
        sleep_enabled: bool = False,
        redactor: Redactor | None = None,
        llm_planner: LocalLLMPlanner | None = None,
    ) -> None:
        self.allow_interaction = bool(allow_interaction)
        self.allowed_domains = list(allowed_domains or [])
        self.max_steps = max(1, min(30, int(max_steps)))
        self.wpm = float(wpm)
        self.seed = seed
        self.sleep_enabled = bool(sleep_enabled)
        self.redactor = redactor or Redactor()
        self.llm_planner = llm_planner

    async def run(
        self,
        endpoint: str,
        prompt: str,
        *,
        target_selector: str = "1",
        timeout: float = 20.0,
        bundle_path: str = "",
        hmac_key: bytes | str | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        safety = check_prompt_safety(prompt)
        if not safety["ok"]:
            return {
                "ok": False,
                "status": safety["code"],
                "error": safety["reason"],
                "rule": safety.get("rule", ""),
                "rehearsed": not self.allow_interaction,
                "trace": [],
            }

        discovered = await asyncio.to_thread(discover_tabs, endpoint, timeout=min(timeout, 10.0))
        selection = select_tabs_detailed(discovered, [target_selector] if target_selector else None)
        tab: TabInfo = selection["selected"][0]
        guard: ReadOnlyCDPGuard = (
            ControlledInteractionGuard(allowed_domains=self.allowed_domains)
            if self.allow_interaction
            else ReadOnlyCDPGuard()
        )
        executor = InteractiveExecutor(
            rehearse=not self.allow_interaction,
            wpm=self.wpm,
            seed=self.seed,
            sleep_enabled=self.sleep_enabled,
            redactor=self.redactor,
        )

        trace: list[dict[str, Any]] = []
        captured_snapshots: list[TabSnapshot] = []
        plan: AgentPlan
        session = WebSocketCDPSession(tab.web_socket_debugger_url, timeout=timeout, guard=guard)
        async with session:
            if self.llm_planner is not None:
                obs = await executor.observe_targets(session)
                compact = [
                    {
                        "target_id": t.get("target_id"),
                        "role": t.get("role"),
                        "label": t.get("label"),
                        "container": t.get("container"),
                        "disabled": t.get("disabled"),
                        "sensitive": t.get("sensitive"),
                    }
                    for t in (obs.get("targets") or [])[:25]
                ]
                plan = self.llm_planner.plan(prompt, target_summaries=compact)
            else:
                plan = DeterministicPromptPlanner(max_steps=self.max_steps).plan(prompt)

            if not plan.steps:
                return {
                    "ok": False,
                    "status": "empty_plan",
                    "plan": plan.to_dict(),
                    "error": "No executable steps could be planned from the prompt.",
                    "trace": [],
                }

            for step in plan.steps:
                if step.action == "env_audit":
                    res = await audit_tab_environment(session, tab, redactor=self.redactor)
                    trace.append({"step_index": step.step_index, "action": step.action, "ok": True, "result": res})
                    continue

                if step.action == "runtime_audit":
                    collector = RuntimeInstrumentationCollector(self.redactor)
                    session.add_event_listener(collector.handle_event)
                    await session.call("Network.enable", {})
                    await session.call("Runtime.enable", {})
                    wait_ms = max(0, min(5000, int(step.params.get("duration_ms") or 400)))
                    if wait_ms > 0:
                        await asyncio.sleep(wait_ms / 1000.0)
                    objs = await inspect_live_objects(
                        session,
                        search_query=str(step.params.get("search_query") or ""),
                        redactor=self.redactor,
                    )
                    res = {**collector.finalize(), "live_objects": objs}
                    trace.append({"step_index": step.step_index, "action": step.action, "ok": True, "result": res})
                    continue

                if step.action == "snapshot":
                    snap = await SnapshotExtractor(redactor=self.redactor, capture_logs=False).extract(session, tab)
                    captured_snapshots.append(snap)
                    trace.append(
                        {
                            "step_index": step.step_index,
                            "action": step.action,
                            "ok": True,
                            "result": {"snapshot_id": snap.snapshot_id, "content_sha256": snap.content_digest()},
                        }
                    )
                    continue

                if step.action in ("compare", "synthesize"):
                    batch = await capture_tab_batch(
                        endpoint,
                        extractor=SnapshotExtractor(redactor=self.redactor, capture_logs=False, include_dom=(step.action == "compare")),
                        timeout=timeout,
                        isolate_failures=True,
                        tabs=discovered,
                    )
                    captured_snapshots.extend(batch["snapshots"])
                    if step.action == "compare":
                        snaps = batch["snapshots"]
                        if len(snaps) >= 2:
                            res = compare_many(snaps) if len(snaps) > 2 else compare_snapshots(snaps[0], snaps[1])
                        elif len(snaps) == 1:
                            res = compare_snapshots(snaps[0], snaps[0])
                        else:
                            raise CDPError("No tabs could be captured for comparison.")
                    else:
                        res = synthesize_tabs(
                            batch["snapshots"],
                            failed_tabs=batch["failed_tabs"],
                            telemetry=batch["telemetry"],
                        )
                    trace.append({"step_index": step.step_index, "action": step.action, "ok": True, "result": res})
                    continue

                if step.action == "wait":
                    ms = max(0.0, min(5000.0, float(step.params.get("ms") or 200.0)))
                    if self.allow_interaction:
                        await asyncio.sleep(ms / 1000.0)
                    trace.append(
                        {
                            "step_index": step.step_index,
                            "action": step.action,
                            "ok": True,
                            "result": {"status": "rehearsed" if not self.allow_interaction else "waited", "ms": ms},
                        }
                    )
                    continue

                step_res = await executor.execute_step(session, step.action, step.params)
                trace.append({"step_index": step.step_index, "action": step.action, "ok": bool(step_res.get("ok")), "result": step_res})
                if not step_res.get("ok"):
                    break

        overall_ok = all(bool(item.get("ok")) for item in trace)
        result: dict[str, Any] = {
            "schema_version": 1,
            "type": "agent_run",
            "ok": overall_ok,
            "status": "completed" if overall_ok else "halted",
            "mode": "controlled_interaction" if self.allow_interaction else "read_only_rehearsal",
            "rehearsed": not self.allow_interaction,
            "tab_uid": tab.tab_uid,
            "guard": guard.summary(),
            "plan": plan.to_dict(),
            "trace": trace,
            "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

        if bundle_path:
            bundle_res = build_bundle(
                result,
                captured_snapshots,
                output_path=bundle_path,
                metadata={"mode": result["mode"], "planner": plan.planner},
                hmac_key=hmac_key,
                extra_files={
                    "agent_trace.json": json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
                },
            )
            result["bundle"] = bundle_res
        return result
