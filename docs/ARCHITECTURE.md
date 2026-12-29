# AuditBrowser CDP Architecture (`v0.4.0`)

AuditBrowser CDP is organized around a **dual-guard security boundary** and a **Plan → Rehearse → Guard → Act → Verify → Audit Bundle** pipeline.

## Dual-Guard CDP Boundary

| Guard | Default For | Allowed Extra Capabilities | Always Forbidden |
| --- | --- | --- | --- |
| `ReadOnlyCDPGuard` | `snapshot`, `compare`, `audit`, `synthesize`, `env-audit`, `runtime`, default `agent` (rehearsal) | 5 exact built-in read-only JS expressions, read-only `Runtime.queryObjects` / `getProperties` / `releaseObjectGroup` on 11 built-in prototypes | `Input.*`, `Page.navigate`, `Page.addScriptToEvaluateOnNewDocument`, `Network.setCookie`, `DOMStorage.set/remove/clear`, `Runtime.callFunctionOn`, `Fetch.enable`, `Browser.close`, `Target.closeTarget` |
| `ControlledInteractionGuard` | Opt-in only (`--allow-interaction` / `allow_interaction=True`) | `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, `Input.insertText`, `Page.navigate` (strict `http(s)` + optional domain allowlist/denylist) | `Page.addScriptToEvaluateOnNewDocument`, `Network.setCookie`, `DOMStorage.set/remove/clear`, `Runtime.callFunctionOn`, `javascript:`/`file:`/`data:` URLs |

## Six Architectural Pillars

1. **Read-only environment & challenge-gate auditing (`env_audit.py`)**:
   - Inspects `navigator.webdriver`, `userAgentData` vs `platform` consistency, `window.chrome`, plugins/languages counts, viewport dimensions, WebGL renderer summary, and HTTPS/CSP posture.
   - Detects CAPTCHA/bot challenge widgets (`reCAPTCHA`, `hCaptcha`, `Cloudflare Turnstile`, challenge DOM/titles) and enforces `action_policy: "stop_and_report"` — never spoofs fingerprints or bypasses gates.
2. **Passive runtime instrumentation & heap inspection (`runtime.py`)**:
   - Subscribes to CDP `Network.*` and `Runtime.exceptionThrown` events to track Fetch/XHR latency (`p50`/`p95`), HTTP errors, and WebSocket handshakes/frames with secret redaction.
   - Inspects custom `window` globals (omitting sensitive key names) and queries allowlisted prototypes via `Runtime.queryObjects` → `Runtime.getProperties` → `Runtime.releaseObjectGroup` in `finally`.
3. **Humanized input kinematics & container-disambiguated actuation (`humanized.py`)**:
   - Generates smooth cubic Bézier pointer trajectories (`cubic_bezier_path`, safe interior `15%..85%` bbox clamping, minimum-jerk easing, Fitts duration), natural digraph-aware typing schedules (`natural_typing_schedule`), and exact-sum decaying scroll impulses (`inertial_scroll_steps`).
   - Resolves interactive controls by label + enclosing container context (`fieldset > legend`, `[aria-label]`, `dialog`/`form`/`section`) + role, blocking ambiguous ties, disabled elements, password/sensitive fields, and challenge-gated pages.
   - Re-observes post-action DOM/viewport/focus state to assign objective `verified: bool` status and trips `ActionCircuitBreaker` after consecutive failures.
4. **Prompt-driven browser agent (`agent.py`)**:
   - `check_prompt_safety()` refuses CAPTCHA-bypass or fingerprint-spoofing prompts before planning.
   - Offers an offline EN/VI `DeterministicPromptPlanner` and an opt-in loopback-first OpenAI-compatible `LocalLLMPlanner`.
   - Defaults to **Read-Only Rehearsal Mode** (`allow_interaction=False`), returning exact planned targets and Bézier endpoints with zero mutations.
5. **Multi-tab diffing, synthesis matrix & schema validation (`diff.py`, `synthesis.py`, `schema_check.py`, `report.py`)**:
   - Immutable `cdp:<id>` `tab_uid` locking, fault-isolated batch capture (`discovery_ms`, `fanout_ms`, `speedup_ratio`), 21-criterion EN/VI normalization with cross-currency safety, cell-level table diffs, and ISO table data-contract validation.
6. **Tamper-evident audit bundles & integrity monitoring (`bundle.py`, `integrity.py`)**:
   - Deterministic `.abzip` archives with per-file SHA-256, 64 KiB `file_chunks`, domain-separated binary Merkle root, `hmac_key_id`, single-file inclusion proofs, hardened `read_bundle_member_safe()`, and `BundleIntegrityMonitor` / `IntegrityWatchDaemon` (including `baseline_corrupted` alerts).
