# Changelog

All notable changes to **AuditBrowser CDP** are documented in this file.

## 0.4.0 — 2026-12-30

### Added
- **Read-only browser environment & challenge-gate auditor (`env_audit.py`, CLI `env-audit`)**:
  - Passively audits `navigator.webdriver`, User-Agent vs `platform` / `userAgentData` consistency, `window.chrome`, plugins/languages counts, viewport dimensions, WebGL vendor/renderer summary, and HTTPS/CSP posture.
  - Detects CAPTCHA and anti-bot challenge gates (`reCAPTCHA`, `hCaptcha`, `Cloudflare Turnstile`, challenge DOM/titles) and enforces `action_policy="stop_and_report"` instead of bypassing gates or spoofing browser fingerprints.
- **Passive runtime instrumentation & live heap inspection (`runtime.py`, CLI `runtime`)**:
  - `RuntimeInstrumentationCollector` captures Fetch/XHR requests with `p50`/`p95` latency and HTTP error tracking, WebSocket handshakes/frames (redacted previews), and runtime exceptions without script injection.
  - `inspect_live_objects()` lists custom `window` globals (excluding sensitive key names) and queries allowlisted built-in prototypes via `Runtime.queryObjects` → `Runtime.getProperties` → `Runtime.releaseObjectGroup`.
- **Humanized input kinematics & opt-in controlled interaction (`humanized.py`)**:
  - Seedable `cubic_bezier_path()` (safe interior `15%..85%` bbox clamping, minimum-jerk easing, Fitts timing), digraph-aware `natural_typing_schedule()`, and exact-sum decaying `inertial_scroll_steps()`.
  - Container-disambiguated `resolve_interactive_target()`, `ActionCircuitBreaker`, and opt-in `ControlledInteractionGuard` (`--allow-interaction`), which still hard-blocks `Page.addScriptToEvaluateOnNewDocument`, cookie/storage mutations, `Runtime.callFunctionOn`, and non-`http(s)` navigation.
- **Prompt-driven browser agent (`agent.py`, CLI `agent`)**:
  - `check_prompt_safety()` refuses CAPTCHA-bypass or stealth/fingerprint-spoofing prompts before planning.
  - Includes offline EN/VI `DeterministicPromptPlanner`, opt-in loopback-first `LocalLLMPlanner`, and `BrowserAgentRunner` defaulting to **read-only rehearsal mode** with redacted trace output and optional `.abzip` bundle packaging.
- **Architecture documentation & runnable demo**:
  - Added `docs/ARCHITECTURE.md` and `examples/demo_walkthrough.py`.

## 0.3.1 — 2026-12-30

### Fixed
- **Accurate batch concurrency telemetry (`snapshot.py`)**: separated HTTP discovery timing (`discovery_ms`) from concurrent WebSocket fan-out timing (`fanout_ms`) so `speedup_ratio` reflects true parallel tab speedup instead of being skewed by local HTTP discovery latency.
- **Hardened bundle snapshot loading (`bundle.py`, `cli.py`)**: added `read_bundle_member_safe()` (Zip-Slip, symlink, encryption, single-member size cap, compression-ratio zip-bomb guard, and bounded reads) and routed `validate-tables` bundle extraction through it instead of raw `zipfile.ZipFile.read()`.
- **Non-colliding surviving tab labels & all-failed guard (`cli.py`)**: preserved original `Tab A` / `Tab B` / `Tab C` slot labels when `--isolate-failures` drops an earlier tab during `synthesize` or `compare --matrix`, and raised a clear error if every selected tab fails.
- **Corrupted baseline alert (`integrity.py`)**: stopped silently swallowing unreadable/corrupted persistent `--baseline` JSON files; `BundleIntegrityMonitor.scan_once()` now emits a `critical` `baseline_corrupted` alert.
- **GitHub Actions Node 24 runtime (`tests.yml`, `release.yml`)**: opted into `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24` to eliminate Node 20 deprecation warnings on CI runners.

## 0.3.0 — 2026-12-30

### Added
- **Stable tab identity & fault-isolated batching (`cdp.py`, `snapshot.py`)**:
  - Immutable `cdp:<id>` `tab_uid`, parsed `domain`, and 1-based `discovery_index` on `TabInfo`.
  - Prefixed selectors (`cdp:`, `id:`, `domain:`, `title:`, `url:`) and `select_tabs_detailed(..., strict_ambiguity=True)` ambiguity guard.
  - `capture_tab_batch()` with `asyncio.Semaphore` concurrency, `total_timeout`, per-tab fault isolation (`isolate_failures=True`), exact `tab_uid` column locking, and timing telemetry (`total_ms`, `sum_tab_ms`, `speedup_ratio`, `per_tab_ms`).
  - Accessible WCAG AA tab color tokens (`TAB_PALETTE`, `get_tab_palette`, `get_tab_short_label`).
- **Canonical multi-tab specification synthesis & scorecard (`synthesis.py`, `report.py`)**:
  - EN/VI 21-criterion taxonomy (`price`, `original_price`, `discount`, `cpu`, `ram`, `storage`, `gpu`, `display`, `refresh_rate`, `screen_size`, `battery`, `charging`, `camera`, `weight`, `os`, `ports`, `warranty`, `rating`, `brand`, `availability`, `shipping`).
  - Currency and unit normalizers (`VND` including `triệu`/`tỷ`/`k`, `USD`, `EUR`, `GBP`, `TB→GB`, `MB→GB`, `g→kg`, `lb→kg`, `năm→months`, `Hz`, `W`, `in`, `MP`, `Wh`/`mAh`).
  - Cross-currency and mixed-unit guard preventing bogus numeric comparisons across incompatible units.
  - Zero-JS self-contained HTML, Markdown, and CSV matrix exporters (`render_synthesis_html`, `render_synthesis_markdown`, `render_synthesis_csv`) with `BEST` badges, delta summaries, failed/drifted tab banners, and value scorecard.
- **Enhanced structured extraction & cell-level table diffs (`structured.py`, `diff.py`)**:
  - Read-only extraction extended to 2-part spec rows (`li`, `[class*="spec"]`, `[class*="param"]`, `[class*="attr"]`), price microdata (`[itemprop="price"]`, `[data-price]`), and ARIA grids (`[role="table"]`, `[role="grid"]`).
  - `tables_changed` diff entries now include bounded `rows_added`, `rows_removed`, and `cell_changes`.
- **Web table schema & ISO data-contract validator (`schema_check.py`)**:
  - `FieldRule`, `TableContract`, `validate_table_data`, and `validate_snapshot_tables` supporting `string`, `integer`, `float`, `currency`, `percent`, `date` (strict calendar checks + EN/VI date parsing to `YYYY-MM-DD`), and `boolean`.
  - Diacritic-folded header alias matching, `unique`, `pattern`, `allowed_values`, `min`/`max` bounds, and CLI validation against snapshots or `.abzip`/`.zip` bundles (`validate-tables --fail-on-violation`).
- **Chunked Merkle verification, inclusion proofs & HMAC key IDs (`bundle.py`)**:
  - Fixed 64 KiB `file_chunks` SHA-256 digests in `manifest.json` to pinpoint exact corrupted byte chunks (`tampered_chunks`) while preserving the 3-key `files` inventory for full stdlib verifier compatibility.
  - Non-reversible `hmac_key_id` fingerprint (`compute_hmac_key_id`) and `--hmac-key-file` / `load_hmac_key()` support.
  - Single-file Merkle inclusion proofs (`build_merkle_proof`, `verify_merkle_proof`, CLI `merkle-proof` and `verify-proof`).
- **Non-destructive real-time bundle integrity monitor (`integrity.py`)**:
  - `BundleIntegrityMonitor` and `IntegrityWatchDaemon` with `(size, mtime_ns, sidecar)` fast-path polling and periodic deep verification detecting `bundle_tampered`, `bundle_replaced`, `sidecar_tampered`, `sidecar_deleted`, `bundle_deleted`, and `bundle_added`.
  - CLI `watch-bundles` with `--once`, `--interval`, `--deep-interval`, `--recursive`, `--baseline`, `--events-out`, and `--fail-on-alert`.
- **Redaction telemetry & locale patterns (`redaction.py`)**:
  - Added Vietnam phone numbers, forward-slash Windows user paths, and EN/VI OTP phrase scrubbing.
  - Added secret-free category counters (`Redactor.stats()`, `reset_stats()`, embedded in `Redactor.info()`).
- **New CLI commands & flags (`cli.py`)**:
  - `synthesize`, `synthesize-files`, `validate-tables`, `merkle-proof`, `verify-proof`, `watch-bundles`.
  - Added `--strict-selectors`, `--isolate-failures`, `--max-concurrency`, `--total-timeout`, `--hmac-key-file`, and `--matrix*` flags.
- **Fixtures, preview & release automation**:
  - Added `examples/snapshots/laptop_store_a.json`, `examples/snapshots/laptop_store_b.json`, `examples/schemas/order_summary_schema.json`, `docs/audit-preview.svg`, and `.github/workflows/release.yml` (building standalone `AuditBrowser.exe`, wheel, sdist, and `SHA256SUMS.txt`).

### Fixed
- Prevented `_PHONE_RE` in `redaction.py` from misclassifying thousands-grouped Vietnamese currency amounts (`24.990.000₫`, `1.250.000 đ`) as phone numbers while keeping real phone number redaction intact.
- Preserved decimal and grouping separators during unit folding in `synthesis.py` so weights like `1.240 g` normalize accurately to `1.24 kg`.
- Treated 1-row 2-column tables with generic key headers (`Feature`, `Spec`, `Thông số`, `Tiêu chí`, ...) as key-value pairs in `synthesis.py`.
- Updated CLI JSON file readers (`_load_snapshot_file`, `validate-tables --schema`, `verify-proof`) to use `utf-8-sig` so UTF-8 BOM JSON files generated by Windows PowerShell 5.1 load cleanly.

## 0.2.0 — 2026-12-28

### Added
- Structured read-only page extraction (`SAFE_PAGE_STRUCTURE_JS`), `Accessibility.getFullAXTree` summaries, SPA hydration stability wait (`--wait-stable-ms`), and content drift detection.
- `strict` redaction mode replacing free-form text and URL paths/queries with stable SHA-256 references.
- Self-contained HTML, Markdown, and CSV report exporters (`render_report_html`, `render_report_markdown`, `render_report_csv`) with XSS escaping.
- Local CDP endpoint discovery (`endpoints`, `--endpoint auto`, `DevToolsActivePort` probing).
- Hardened ZIP verification limits (member count, single-member size, total decompressed budget, compression ratio, bounded reads).

## 0.1.0 — 2026-12-25

### Added
- Initial zero-mutation `ReadOnlyCDPGuard`, async WebSocket CDP session, DOM/storage/cookie/network/console snapshot extractor, deterministic diff engine, privacy-preserving `basic` redaction, deterministic SHA-256 + binary Merkle + optional HMAC-SHA256 audit bundles, and offline `auditbrowser` CLI.
