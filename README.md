# AuditBrowser CDP

[![tests](https://img.shields.io/github/actions/workflow/status/minhchi002/AuditBrowser-CDP/tests.yml?branch=main&label=tests)](https://github.com/minhchi002/AuditBrowser-CDP/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/minhchi002/AuditBrowser-CDP)](https://github.com/minhchi002/AuditBrowser-CDP/releases/latest)
[![downloads](https://img.shields.io/github/downloads/minhchi002/AuditBrowser-CDP/total)](https://github.com/minhchi002/AuditBrowser-CDP/releases)
[![license](https://img.shields.io/github/license/minhchi002/AuditBrowser-CDP)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)

**Zero-mutation, read-only Chrome DevTools Protocol auditing: concurrent multi-tab DOM/storage/log diffing, canonical specification matrices, web table schema validation, and chunked Merkle + HMAC audit bundles.**

![AuditBrowser CDP live browser and CLI session](docs/demo.gif)

*Real Google Chrome (`--remote-debugging-port=9222`) recorded side-by-side with Windows Command Prompt running `auditbrowser discover`, `env-audit`, `agent` (live typing into the Filter input & scrolling), concurrent multi-tab `synthesize` opening the generated `matrix.html` as Tab 3, and `verify-bundle`.*

AuditBrowser CDP connects directly to Chromium-based browsers over the Chrome DevTools Protocol (CDP) and observes tabs **without clicking, typing, navigating, scrolling, or mutating the page**. It captures DOM trees, structured page data, Local/Session Storage, cookies, network traffic, and console logs, then produces deterministic diffs, canonical product/plan comparison matrices, table data-contract checks, self-contained HTML/Markdown/CSV reports, and tamper-evident audit archives with real-time integrity monitoring.

> Standalone, local-only, and key-free: **no cloud AI APIs, no telemetry, no external assets**, and only one runtime dependency (`websockets>=12`).

**Version:** 0.4.0 · **License:** MIT · **Platform:** Windows / Linux / macOS · **Python:** 3.10+

### Download for non-developers

- **Windows executable:** download `AuditBrowser.exe` from the [latest GitHub Release](https://github.com/minhchi002/AuditBrowser-CDP/releases/latest) (no Python installation required).
- **Python package:** download `auditbrowser_cdp-0.4.0-py3-none-any.whl` and `.tar.gz` (plus `SHA256SUMS.txt` for integrity verification) from the same Release, or install from source below.
- **SmartScreen note:** `AuditBrowser.exe` is unsigned, so Windows SmartScreen may show a prompt. Choose **More info → Run anyway**.

---

## Table of contents

- [Why AuditBrowser CDP](#why-auditbrowser-cdp)
- [Architecture](#architecture)
- [Features](#features)
- [Installation](#installation)
- [Quick start cookbook](#quick-start-cookbook)
- [CLI reference](#cli-reference)
- [Python API](#python-api)
- [Zero-mutation read-only CDP guarantee](#zero-mutation-read-only-cdp-guarantee)
- [Privacy and redaction](#privacy-and-redaction)
- [Data formats](#data-formats)
- [Security notes](#security-notes)
- [Known limitations](#known-limitations)
- [Project structure](#project-structure)
- [Troubleshooting](#troubleshooting)
- [Development and testing](#development-and-testing)
- [License](#license)

---

## Why AuditBrowser CDP

Browser auditing, regression diffing, and multi-tab price/spec comparison tools frequently suffer from four problems:

1. **Unintended mutation:** driving pages with click/type automation alters analytics, shopping carts, or server state.
2. **Stale or shifted tab targets:** selecting tabs by title substring or positional index breaks whenever two tabs share the same title or tabs reorder mid-run.
3. **Unverifiable evidence:** screenshots and ad-hoc JSON dumps leak secrets/PII and offer no cryptographic proof that the evidence was not modified later.
4. **Brittle tables and locale drift:** comparing `24.990.000₫` with `22,49 triệu`, `1 TB` with `512 GB`, or validating Vietnamese dates (`15/08/2026`, `ngày 5 tháng 9 năm 2026`) breaks naive string diffing.

AuditBrowser CDP addresses all four in a single auditable, strictly read-only CLI and Python library.

---

## Architecture

```mermaid
flowchart LR
    B["Chromium / Edge / Brave<br/>(/json/list + WS)"] --> G["ReadOnlyCDPGuard<br/>(strict allowlist)"]
    G --> C["capture_tab_batch<br/>(tab_uid + semaphore + isolation)"]
    C --> R["Redactor<br/>(basic / strict + stats)"]
    R --> D["Diff Engine<br/>(DOM / storage / cookies / cell tables)"]
    R --> S["Synthesis Matrix<br/>(21 EN/VI specs + scorecard)"]
    R --> V["TableContract Validator<br/>(ISO date & numeric checks)"]
    D --> E["Reports<br/>(HTML / MD / CSV)"]
    S --> E
    D --> Z["Deterministic .abzip Bundle<br/>(SHA-256 + 64 KiB Merkle + HMAC)"]
    S --> Z
    E --> Z
    Z --> P["Merkle Inclusion Proof<br/>(merkle-proof / verify-proof)"]
    Z --> W["BundleIntegrityMonitor<br/>(& IntegrityWatchDaemon)"]
```

---

## Features

### 1. Zero-mutation read-only CDP observation
- Direct WebSocket CDP sessions per tab (`webSocketDebuggerUrl` from `/json/list`).
- Central allowlist guard (`ReadOnlyCDPGuard`): permits only observation commands and blocks all input, navigation, DOM mutation, cookie mutation, storage mutation, and target lifecycle commands before transmission.
- `Runtime.evaluate` accepts **only two exact built-in read-only expressions** (`SAFE_STORAGE_JS` and `SAFE_PAGE_STRUCTURE_JS`) with `returnByValue=True`, `awaitPromise=False`, and `userGesture=False`.

### 2. Stable `tab_uid`, ambiguity guard & fault-isolated batching
- Every discovered target carries an immutable `tab_uid` (`cdp:<id>`), normalized `domain`, and 1-based `discovery_index`.
- Supports explicit selectors: `cdp:<id>`, 1-based index, exact target id, prefixed filters (`id:`, `domain:`, `title:`, `url:`), or case-insensitive substring.
- `select_tabs_detailed(..., strict_ambiguity=True)` rejects ambiguous selectors that match multiple tabs instead of guessing silently.
- `capture_tab_batch()` fans out concurrently via `asyncio.Semaphore` with optional `--total-timeout`, preserves exact selector column ordering locked to `tab_uid`, isolates broken/disconnected tabs (`--isolate-failures`), and emits timing telemetry (`total_ms`, `sum_tab_ms`, `speedup_ratio`, `per_tab_ms`).

### 3. Real-time capture per tab
- **DOM tree** via `DOMSnapshot.captureSnapshot` (deterministic paths such as `doc0/html[1]/body[1]/main[1]/h1[1]`). Inline text inside `<script>`, `<style>`, `<noscript>`, and `<template>` is intentionally omitted while retaining element shells.
- **Local & Session Storage** via `DOMStorage.getDOMStorageItems` with built-in read-only script fallback.
- **Cookies** via `Network.getCookies` scoped strictly to `http(s)` tab URLs (never dumps the whole browser cookie jar for `about:blank` or internal tabs).
- **Network & console streams**: `requestWillBeSent`, `responseReceived`, `loadingFailed`, `Runtime.consoleAPICalled`, `Runtime.exceptionThrown`, `Log.entryAdded`.
- **Structured page model** (`SAFE_PAGE_STRUCTURE_JS` + `Accessibility.getFullAXTree`):
  - `headings`, `description`, `meta`, deduplicated `links`, `forms` (field names/types only; password fields marked `value_redacted`), `tables` (HTML `<table>` and ARIA `[role="table"]`/`[role="grid"]`), `key_values` (`<dl>`, 2-cell `<tr>`, 2-part spec rows `<li>`/`[class*="spec"]`/`[class*="param"]`/`[class*="attr"]`, `[itemprop="price"]`/`[data-price]`), `json_ld` (recursively scrubbed), and compact AX summary (`node_count`, top roles, landmarks, unnamed interactive count, ignored count).
  - SPA hydration stability wait (`--wait-stable-ms`, default `800`) and mid-capture navigation drift detection (`page.drift_detected`).

### 4. Deterministic diff engine & cell-level table diffs
- Pairwise (`compare_snapshots`) and multi-tab baseline (`compare_many`) comparisons across DOM, storage, cookies, network, console, structured page sections, accessibility metrics, and tab metadata.
- Table diffs (`tables_changed`) include bounded `rows_added`, `rows_removed`, and `cell_changes` (`row_index`, `column`, `old`, `new`).
- Configurable ignore filters: `--ignore-attr`, `--ignore-path` (index-boundary safe so `div[1]` does not swallow `div[10]`), and `--ignore-storage-key`.

### 5. Canonical EN/VI multi-tab specification synthesis & scorecard
- Aligns heterogeneous English and Vietnamese labels across **21 canonical criteria** (`price`, `original_price`, `discount`, `cpu`, `ram`, `storage`, `gpu`, `display`, `refresh_rate`, `screen_size`, `battery`, `charging`, `camera`, `weight`, `os`, `ports`, `warranty`, `rating`, `brand`, `availability`, `shipping`) plus custom criteria.
- Normalizes currencies (`VND` including shorthand `triệu`/`tỷ`/`k`, `USD`, `EUR`, `GBP`) and physical units (`TB→GB`, `MB→GB`, `g→kg`, `lb→kg`, `năm→months`, `Hz`, `W`, `in`, `MP`, `Wh`/`mAh`).
- **Cross-currency & mixed-unit safety guard**: never picks a numeric winner or computes raw differences across incompatible units (e.g., `VND` vs `USD`, or `Wh` vs `mAh`).
- Generates color-coded `Tab A` / `Tab B` ... matrices with WCAG AA palette accents, `BEST` badges, `delta_summary`, failed/drifted tab warning banners, and a value scorecard (`value_score`, `spec_coverage_ratio`, `category_wins`, `winning_criteria`).

### 6. Web table schema & ISO data-contract validator
- Validates extracted tables directly from snapshot JSON files **or** inside `.abzip`/`.zip` bundles (`validate-tables`).
- Supports `string`, `integer`, `float`, `currency`, `percent`, `date` (strict calendar checks rejecting `31/02/2026` or `29/02/2025`, plus ISO/DMY/MDY/YMD, English month names, and Vietnamese natural dates like `ngày 5 tháng 9 năm 2026` → `2026-09-05`), and `boolean`.
- Supports diacritic-folded header alias matching, `unique`, `pattern`, `allowed_values`, `min_value`/`max_value`, `min_date`/`max_date`, `min_rows`/`max_rows`, and `strict_extra_columns`.

### 7. Tamper-evident chunked Merkle + HMAC bundles & inclusion proofs
- Deterministic ZIP archives (`.abzip` / `.zip`) with fixed timestamps (`1980-01-01T00:00:00`), fixed permissions (`0644`), and sorted entries — identical inputs produce identical SHA-256 digests regardless of output filename or directory.
- Per-file SHA-256, fixed **64 KiB `file_chunks`** digests (`tampered_chunks` pinpoints exact corrupted chunk indices), domain-separated binary **Merkle root**, `content_bundle_sha256`, `manifest_sha256`, and optional **HMAC-SHA256** (`--hmac-key-env` or `--hmac-key-file`) paired with a non-reversible `hmac_key_id` fingerprint.
- Offline single-file **Merkle inclusion proofs** (`merkle-proof` and `verify-proof`) let third parties verify one payload member against a published root without sharing the entire archive.
- Hardened `verify-bundle` rejects path traversal, symlinks, duplicate/encrypted members, excessive entry counts (`5000`), single-member size (`64 MiB`), total decompressed size (`512 MiB`), and compression ratio (`200:1`) using bounded streaming reads.

### 8. Non-destructive real-time bundle integrity monitor
- `BundleIntegrityMonitor` and background `IntegrityWatchDaemon` (`watch-bundles` CLI) monitor a file or directory without modifying, moving, or deleting watched archives.
- Fast-path stat checks `(size, mtime_ns, sidecar_exists, sidecar_mtime_ns)` combined with periodic deep verification (`--deep-interval`) detect:
  - `bundle_tampered` (with exact `tampered_chunks` when applicable)
  - `bundle_replaced` (valid swapped archive whose `archive_sha256`, `merkle_root_sha256`, or `audit_id` changed from baseline)
  - `sidecar_tampered` / `sidecar_deleted`
  - `bundle_deleted` / `bundle_added`
- **Optional persistent baseline JSON (`--baseline`) and append-only secret-free JSONL event log (`--events-out`).**

### 9. Environment & challenge-gate auditing (`env-audit`)
- Passively inspects `navigator.webdriver`, User-Agent vs `platform` / `userAgentData` consistency, `window.chrome`, plugins/languages counts, viewport dimensions, WebGL vendor/renderer summary, and HTTPS/CSP posture.
- Detects visible CAPTCHA / anti-bot gates (`reCAPTCHA`, `hCaptcha`, `Cloudflare Turnstile`, challenge DOM/titles) and enforces `action_policy: "stop_and_report"` — **never spoofs browser fingerprints or bypasses anti-bot challenges**.

### 10. Passive runtime instrumentation & live heap inspection (`runtime`)
- Subscribes passively to CDP `Network.*` and `Runtime.exceptionThrown` events to track Fetch/XHR calls with `p50`/`p95` latency and HTTP errors, plus WebSocket handshakes and redacted frame previews.
- Lists custom `window` globals (omitting sensitive key names) and queries allowlisted built-in prototypes via `Runtime.queryObjects` → `Runtime.getProperties` → `Runtime.releaseObjectGroup`.

### 11. Humanized kinematics & prompt-driven browser agent (`agent`)
- Seedable `cubic_bezier_path()` (interior `15%..85%` bbox clamping, minimum-jerk easing, Fitts timing), digraph-aware `natural_typing_schedule()`, and exact-sum decaying `inertial_scroll_steps()`.
- `BrowserAgentRunner` follows **Prompt Safety Gate → Plan → Rehearse (default, read-only) or Controlled Act → Verify → Redacted Trace → Optional `.abzip` Bundle**.
- Supports an offline EN/VI `DeterministicPromptPlanner` and an opt-in loopback-first OpenAI-compatible `LocalLLMPlanner`. Interactive actuation requires explicit `--allow-interaction` (`ControlledInteractionGuard`), which still forbids script injection, cookie/storage mutation, and non-`http(s)` navigation. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full dual-guard matrix.

---

## Installation

### From source (Python 3.10+)

```bash
git clone https://github.com/minhchi002/AuditBrowser-CDP.git
cd AuditBrowser-CDP
pip install -e .

# With development & lint/test tools:
pip install -e ".[dev]"

# With PyInstaller / wheel build tools:
pip install -e ".[packaging]"
```

### Standalone Windows binary

Download `AuditBrowser.exe` from the [Releases page](https://github.com/minhchi002/AuditBrowser-CDP/releases/latest) and verify its checksum against `SHA256SUMS.txt`:

```powershell
Get-FileHash .\AuditBrowser.exe -Algorithm SHA256
```

---

## Quick start cookbook

### 1. Offline checkout diff + reports + audit bundle

No browser is required for the bundled checkout fixtures:

```bash
auditbrowser compare-files \
  examples/snapshots/tab_a.json \
  examples/snapshots/tab_b.json \
  --output out/report.json \
  --html-out out/report.html \
  --md-out out/report.md \
  --csv-out out/report.csv \
  --bundle out/audit.abzip

auditbrowser verify-bundle out/audit.abzip
auditbrowser inspect-bundle out/audit.abzip
```

Add `--fail-on-diff` to exit with code `2` when differences are detected (handy for CI gates).

### 2. Offline multi-tab product specification matrix

```bash
auditbrowser synthesize-files \
  examples/snapshots/laptop_store_a.json \
  examples/snapshots/laptop_store_b.json \
  --html-out out/matrix.html \
  --md-out out/matrix.md \
  --csv-out out/matrix.csv \
  --bundle out/laptops.abzip
```

Real output from the bundled fixtures:
- `laptop_store_a`: score `120.0` (`11/11` coverage, 4 wins: `Storage / SSD`, `Battery`, `Weight`, `Warranty`)
- `laptop_store_b`: score `120.0` (`11/11` coverage, 4 wins: `Price`, `RAM / Memory`, `Refresh Rate`, `Rating`)
- Normalizes `1 TB → 1024 GB`, `1.240 g → 1.24 kg`, `2 năm → 24 months`, and `22,49 triệu → 22.490.000 VND`.

### 3. Live Chrome / Edge / Brave zero-mutation audit

Start a dedicated Chromium profile with remote debugging bound to loopback:

```powershell
# Windows (Google Chrome)
& "C:\Program Files\Google\Chrome\Application\chrome.exe" `
  --remote-debugging-port=9222 `
  --user-data-dir="$env:TEMP\auditbrowser-chrome-profile"
```

```bash
# Probe reachable local endpoints (env, port 9222, DevToolsActivePort)
auditbrowser endpoints

# Discover open tabs (shows stable id / tab_uid / domain / title)
auditbrowser discover --endpoint auto

# Capture one tab snapshot
auditbrowser snapshot 1 -o out/tab-a.json --endpoint auto --logs-duration-ms 1500

# Compare multiple tabs by stable cdp:<id> (safe even when titles match)
auditbrowser audit "cdp:TAB_ID_1" "cdp:TAB_ID_2" \
  --endpoint auto \
  --strict-selectors \
  --isolate-failures \
  --max-concurrency 4 \
  --total-timeout 15 \
  --matrix \
  --matrix-html-out out/matrix.html \
  --report-out out/report.json \
  --bundle-out out/live-audit.abzip
```

### 4. Web table data-contract & ISO validation

Validate extracted HTML/ARIA tables from either a snapshot JSON or directly inside an `.abzip`/`.zip` audit bundle:

```bash
auditbrowser validate-tables \
  examples/snapshots/tab_b.json \
  --schema examples/schemas/order_summary_schema.json \
  --normalized-out out/orders_normalized.json \
  --fail-on-violation
```

### 5. HMAC authenticity & single-file Merkle inclusion proofs

```bash
export AUDITBROWSER_HMAC_KEY="your-shared-secret"  # PowerShell: $env:AUDITBROWSER_HMAC_KEY = "..."

# Sign bundle with HMAC-SHA256 (writes hmac_key_id; never writes the key)
auditbrowser compare-files examples/snapshots/tab_a.json examples/snapshots/tab_b.json \
  --bundle out/signed.abzip \
  --hmac-key-env AUDITBROWSER_HMAC_KEY

# Verify integrity + authenticity (or pass --hmac-key-file path/to/key)
auditbrowser verify-bundle out/signed.abzip \
  --hmac-key-env AUDITBROWSER_HMAC_KEY \
  --require-hmac

# Generate and independently verify a Merkle inclusion proof for one member
auditbrowser merkle-proof out/signed.abzip report.json -o out/report.proof.json
auditbrowser verify-proof out/report.proof.json
```

### 6. Real-time bundle integrity monitoring

```bash
# Single baseline/scan check (CI or scheduled task; exits 2 on alert)
auditbrowser watch-bundles out/ --once --baseline out/baseline.json --events-out out/integrity.jsonl --fail-on-alert

# Continuous low-overhead watch daemon
auditbrowser watch-bundles out/ --interval 2 --deep-interval 30 --baseline out/baseline.json --events-out out/integrity.jsonl --json
```

### 7. Environment audit, runtime instrumentation & prompt agent (`v0.4.0`)

```bash
# Run the self-contained end-to-end demo (ephemeral local mock CDP server, zero network calls)
python examples/demo_walkthrough.py

# Passive browser environment & challenge-gate audit (read-only)
auditbrowser env-audit --endpoint auto --fail-on-exposure

# Passive fetch/XHR/WebSocket + live heap object search
auditbrowser runtime 1 --endpoint auto --duration-ms 2000 --search cart --bundle out/runtime.abzip

# Prompt-driven agent in default read-only rehearsal mode (zero mutations)
auditbrowser agent "type 'ultrabook' into 'Search' then click 'Save' in 'Confirm'" --endpoint auto

# Opt-in controlled humanized actuation with domain allowlist and audited trace bundle
auditbrowser agent "type 'ultrabook' into 'Search' then scroll down 200 then click 'Save' in 'Confirm'" \
  --endpoint auto --allow-interaction --allow-domain demo.example --bundle out/agent.abzip
```

---

## CLI reference

Global: `auditbrowser --version`, `auditbrowser <command> --help`

Exit codes: `0` success · `1` error / failed verification · `2` diff / violation / alert detected (when `--fail-on-*` is set).

| Command | Purpose |
|---|---|
| `endpoints` | Probe local Chromium CDP endpoints (env, port 9222, `DevToolsActivePort`) |
| `discover` | List targets from `/json/list` with `id`, `tab_uid`, `domain`, `title`, `url` |
| `snapshot TARGET -o FILE` | Capture one read-only tab snapshot to JSON |
| `compare TARGET...` | Capture live tabs and diff them (2 tabs pairwise; 3+ vs baseline) |
| `compare-files FILE...` | Diff saved snapshot JSON files offline |
| `audit TARGET... --bundle-out FILE` | Capture, diff, export reports/matrix, and build an audit bundle |
| `synthesize TARGET...` | Capture live tabs and build a canonical specification/price matrix + scorecard |
| `synthesize-files FILE...` | Build a specification/price matrix from saved snapshots offline |
| `validate-tables SOURCE --schema JSON` | Validate web tables in a snapshot JSON or audit bundle against a JSON contract |
| `merkle-proof BUNDLE MEMBER` | Generate a Merkle inclusion proof for one member in a bundle |
| `verify-proof PROOF` | Independently verify a Merkle inclusion proof (optional `--file`, `--expected-root`) |
| `watch-bundles PATH` | Monitor audit bundles for tampering, replacement, sidecar drift, or deletion |
| `verify-bundle BUNDLE` | Verify archive, manifest, files, 64 KiB chunks, Merkle root, and optional HMAC |
| `inspect-bundle BUNDLE` | Print manifest summary, `hmac_key_id`, `chunked_merkle`, and file inventory |
| `env-audit [TARGETS...]` | Passive browser environment, exposure score, and challenge-gate audit |
| `runtime [TARGET]` | Observe fetch/XHR/WebSocket traffic, exceptions, globals, and heap prototypes |
| `agent PROMPT` | Prompt-driven audit/workflow (rehearsal by default; opt-in `--allow-interaction`) |

### Common capture & batch flags (`snapshot` / `compare` / `audit` / `synthesize`)

| Option | Default | Description |
|---|---|---|
| `--endpoint URL` | `http://127.0.0.1:9222` | CDP HTTP endpoint or `auto` for local discovery |
| `--logs-duration-ms N` | `1000` | Collect Network/Console events for `N` ms |
| `--no-logs` / `--no-dom` / `--no-storage` / `--no-cookies` | off | Skip specific capture domains |
| `--no-structured` / `--no-ax` | off | Skip structured page extraction or AX tree summary |
| `--wait-stable-ms N` | `800` | Max SPA hydration wait (`0` disables) |
| `--max-dom-nodes N` | `5000` | Cap DOM nodes per snapshot |
| `--redact-level basic\|strict` | `basic` | Basic PII/secret scrubbing or strict digest-only mode |
| `--no-redact` | off | Disable redaction (use only in controlled environments) |
| `--strict-selectors` | off | Fail if a title/url/domain selector matches multiple tabs |
| `--isolate-failures` | off | Preserve healthy tabs when another tab fails or times out |
| `--max-concurrency N` | `4` | Max concurrent WebSocket CDP sessions |
| `--total-timeout SEC` | `0` | Optional wall-clock timeout across the batch (`0` disables) |
| `--timeout SEC` | `20` | Per-command/connection CDP timeout |

### Bundle, matrix, HMAC & watch flags

| Option | Description |
|---|---|
| `--output`, `-o` | Write JSON report / matrix / proof output |
| `--bundle`, `--bundle-out` | Write deterministic `.abzip`/`.zip` audit bundle |
| `--html-out` / `--md-out` / `--csv-out` | Export self-contained HTML, Markdown, or CSV report/matrix |
| `--matrix` / `--matrix-html-out` / `--matrix-md-out` / `--matrix-csv-out` | Attach synthesis matrix outputs during `compare`/`compare-files`/`audit` |
| `--hmac-key-env NAME` | Environment variable containing HMAC-SHA256 key (default: `AUDITBROWSER_HMAC_KEY`) |
| `--hmac-key-file PATH` | File path containing HMAC-SHA256 key (never logged) |
| `--require-hmac` | Require a valid HMAC-SHA256 signature during verification/watching |
| `--expected-sha256 HEX` | Require archive SHA-256 to match an out-of-band digest |
| `--ignore-attr` / `--ignore-path` / `--ignore-storage-key` | Diff ignore filters (repeatable) |
| `--criteria NAME` | Restrict synthesis matrix to selected criteria (repeatable) |
| `--fail-on-diff` / `--fail-on-violation` / `--fail-on-alert` | Return exit code `2` on findings |

---

## Python API

```python
import asyncio
from auditbrowser_cdp import (
    BundleIntegrityMonitor,
    IntegrityWatchDaemon,
    build_bundle,
    build_merkle_proof,
    capture_tab_batch,
    compare_snapshots,
    render_synthesis_html,
    synthesize_tabs,
    validate_snapshot_tables,
    verify_bundle,
    verify_merkle_proof,
)

async def main() -> None:
    batch = await capture_tab_batch(
        "http://127.0.0.1:9222",
        selectors=["cdp:TAB_ID_1", "cdp:TAB_ID_2"],
        isolate_failures=True,
        max_concurrent_tabs=4,
        total_timeout=15.0,
    )
    snaps = batch["snapshots"]
    report = compare_snapshots(snaps[0], snaps[1], left_label="Tab A", right_label="Tab B")
    matrix = synthesize_tabs(snaps, failed_tabs=batch["failed_tabs"], telemetry=batch["telemetry"])
    html_doc = render_synthesis_html(matrix)

    built = build_bundle(
        report,
        snaps,
        output_path="out/audit.abzip",
        extra_files={"exports/matrix.html": html_doc.encode("utf-8")},
    )
    assert verify_bundle("out/audit.abzip")["ok"]

    proof = build_merkle_proof("out/audit.abzip", "report.json")
    assert verify_merkle_proof(proof, expected_merkle_root=built["merkle_root_sha256"])["ok"]

    # Non-destructive background integrity watch
    monitor = BundleIntegrityMonitor("out/", deep_verify_interval_sec=30.0)
    daemon = IntegrityWatchDaemon(monitor, poll_interval_sec=2.0)
    daemon.start()
    # ... later:
    daemon.stop()

asyncio.run(main())
```

---

## Zero-mutation read-only CDP guarantee

`ReadOnlyCDPGuard` is the single outbound choke point for every WebSocket command.

- **Allowed read-only methods:** `Accessibility.enable`, `Accessibility.getFullAXTree`, `Browser.getVersion`, `DOM.describeNode`, `DOM.getDocument`, `DOMSnapshot.captureSnapshot`, `DOMStorage.enable`, `DOMStorage.getDOMStorageItems`, `Log.enable`, `Network.enable`, `Network.getCookies`, `Page.enable`, `Page.getFrameTree`, `Page.getLayoutMetrics`, `Runtime.enable`, `Runtime.evaluate` *(exact built-in expressions or allowlisted prototypes only)*, `Runtime.getProperties`, `Runtime.queryObjects`, `Runtime.releaseObjectGroup`, `Storage.getCookies`, `SystemInfo.getProcessInfo`, `Target.getTargets`.
- **Allowed `Runtime.evaluate` expressions:** `SAFE_STORAGE_JS`, `SAFE_PAGE_STRUCTURE_JS`, `SAFE_ENV_AUDIT_JS`, `SAFE_WINDOW_GLOBALS_JS`, and `SAFE_INTERACTIVE_TARGETS_JS` (plus 11 exact built-in prototype lookups when `returnByValue=False`) — never arbitrary JavaScript, never `document.cookie`, never storage writes, never DOM mutations.
- **Explicitly forbidden (non-exhaustive):** `Page.addScriptToEvaluateOnNewDocument`, `Page.navigate`, `Page.reload`, `Page.captureScreenshot`, `Page.handleJavaScriptDialog`, `Input.*`, `Runtime.callFunctionOn`, `Runtime.compileScript`, `Runtime.runScript`, `DOM.set*`, `DOM.removeNode`, `DOM.focus`, `DOMStorage.set/remove/clear`, `Network.setCookie/deleteCookies/clearBrowserCookies`, `Storage.set/clear*`, `Target.create/close/activateTarget`, `Browser.close`, `Fetch.enable`, and any command outside the allowlist.
- **Opt-in `ControlledInteractionGuard`:** only activated when `--allow-interaction` / `allow_interaction=True` is passed explicitly to `agent`; still blocks stealth script injection, cookie/storage mutation, `Runtime.callFunctionOn`, and non-`http(s)` navigation. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Privacy and redaction

Redaction is **enabled by default** (`--redact-level basic`).

- **Scrubbed in `basic` mode:** `Authorization`/`Cookie`/`Set-Cookie`/`X-API-Key` headers, `Bearer`/`Basic` tokens, API key prefixes (`sk-*`, `ak_*`, `e2b_*`, `AIza*`, `ghp_*`, `github_pat_*`, `hooni_*`, `hf_*`, ...), JWTs, `password=`/`token=`/`otp=`/`cvv=`/`pin=`/`csrf=` assignments, English & Vietnamese OTP phrases (`mã xác nhận 482913`), emails, Vietnam (`+84`/`0...`) and international phone numbers *(thousands-grouped currency values like `24.990.000₫` remain readable)*, Luhn-valid payment cards, non-loopback IPv4/IPv6, MAC addresses, and Windows (`C:\Users\...`, `C:/Users/...`), POSIX (`/home/...`, `/Users/...`), and UNC paths.
- **Additional hashing in `strict` mode:** replaces all free-form text, DOM text, attributes, storage values, and URL paths/queries with stable `[REDACTED_TEXT:sha256:<16-hex>]` / `[REDACTED_URL:sha256:<16-hex>]` digests so change detection continues working without exposing page content.
- **Secret-free telemetry:** `Redactor.stats()` tracks counts across categories (`headers`, `auth_tokens`, `emails`, `user_paths`, `payment_cards`, `ips`, `macs`, `phones`, `secrets`, `query_params`, `cookies`, `storage_items`, `attributes`, `strict_digests`) without storing raw values.

---

## Data formats

- **Bundle format & independent stdlib verifier:** see [docs/BUNDLE_FORMAT.md](docs/BUNDLE_FORMAT.md) for the complete hash chain (`files`, `file_chunks`, `merkle_root_sha256`, `content_bundle_sha256`, `manifest_sha256`, `hmac_key_id`, `hmac_sha256`) and a standalone zero-dependency verification script.
- **Snapshot JSON fixtures:** see [examples/snapshots/tab_a.json](examples/snapshots/tab_a.json), [examples/snapshots/tab_b.json](examples/snapshots/tab_b.json), [examples/snapshots/laptop_store_a.json](examples/snapshots/laptop_store_a.json), and [examples/snapshots/laptop_store_b.json](examples/snapshots/laptop_store_b.json).
- **Table schema contract fixture:** see [examples/schemas/order_summary_schema.json](examples/schemas/order_summary_schema.json).

---

## Security notes

- Keep browser remote debugging bound strictly to `127.0.0.1` using a dedicated audit profile; close the browser when finished.
- Never embed HMAC keys inside bundles or repositories; supply them via `--hmac-key-env` or `--hmac-key-file`.
- AuditBrowser CDP enforces application-level read-only safety; treat exported bundles as confidential if `--no-redact` is used.

---

## Known limitations

- Chromium-based browsers only (Chrome, Edge, Brave, Cốc Cốc, Chromium) with remote debugging enabled.
- DOM diffs use deterministic structural paths (`.../div[2]`); inserting a sibling can shift later indices. Use `--ignore-path` or the canonical specification matrix when comparing redesigned layouts.
- Network and console logs reflect events observed during `--logs-duration-ms`, not historical logs prior to attaching.
- Structured extraction is intentionally bounded (20 headings, 80 links, 10 forms, 10 tables with 30 rows / 12 columns, 60 meta/key-value entries, 6 JSON-LD blocks, AX summaries of 4000 nodes) to keep snapshots deterministic and lightweight.

---

## Project structure

```text
AuditBrowser CDP/
├── .github/workflows/
│   ├── tests.yml           # CI lint + pytest across Ubuntu/Windows & Python 3.10/3.12
│   └── release.yml         # Windows PyInstaller EXE + wheel/sdist + SHA256SUMS + Release
├── docs/
│   ├── ARCHITECTURE.md     # Dual-guard model & six architectural pillars (v0.4.0)
│   ├── BUNDLE_FORMAT.md    # Bundle hash chain & independent stdlib verification
│   └── demo.gif            # Live Chrome + Windows Command Prompt session recording
├── packaging/
│   └── record_live_demo.py # Reproducible local Chrome + Win32 PrintWindow recorder
├── examples/
│   ├── demo_walkthrough.py # Self-contained end-to-end demo (zero external browser)
│   ├── schemas/
│   │   └── order_summary_schema.json
│   └── snapshots/
│       ├── tab_a.json
│       ├── tab_b.json
│       ├── laptop_store_a.json
│       └── laptop_store_b.json
├── src/auditbrowser_cdp/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cdp.py              # endpoint discovery, ReadOnlyCDPGuard, tab_uid, WS client
│   ├── redaction.py        # basic/strict PII & secret scrubbing + category stats
│   ├── structured.py       # allowlisted read-only DOM/ARIA/env/globals/targets JS
│   ├── env_audit.py        # passive environment & challenge-gate auditor
│   ├── runtime.py          # passive fetch/XHR/WS instrumentation & heap inspection
│   ├── humanized.py        # Bézier/typing/scroll kinematics & ControlledInteractionGuard
│   ├── agent.py            # prompt safety gate, EN/VI + local LLM planners & runner
│   ├── snapshot.py         # snapshot models, DOMSnapshot parser, batch capture
│   ├── diff.py             # deterministic diff engine (incl. cell-level table diffs)
│   ├── synthesis.py        # canonical 21-criterion EN/VI spec/price matrix & scorecard
│   ├── schema_check.py     # web table schema & ISO data-contract validator
│   ├── report.py           # zero-JS HTML/Markdown/CSV report & matrix exporters
│   ├── bundle.py           # deterministic ZIP, 64 KiB Merkle chunks, proofs, HMAC key_id
│   ├── integrity.py        # BundleIntegrityMonitor & IntegrityWatchDaemon
│   └── cli.py              # auditbrowser CLI (UTF-8 BOM resilient)
├── tests/
│   ├── conftest.py
│   ├── test_cdp_guard.py
│   ├── test_snapshot_extract.py
│   ├── test_diff_engine.py
│   ├── test_bundle_and_cli.py
│   ├── test_structured_and_reports.py
│   ├── test_v030_upgrades.py
│   └── test_v040_top_tier.py
├── CHANGELOG.md
├── LICENSE
├── pyproject.toml
└── README.md
```

---

## Troubleshooting

- **`No local Chromium CDP endpoint is reachable`:** confirm Chrome/Edge was closed completely before relaunching with `--remote-debugging-port=9222`, and verify `http://127.0.0.1:9222/json/version` responds locally.
- **`Ambiguous tab selector`:** pass `--strict-selectors` off or select tabs explicitly by `cdp:<id>` shown by `auditbrowser discover`.
- **High compression ratio error in `verify-bundle`:** bundles exceeding the `200:1` zip-bomb threshold are intentionally rejected for safety.
- **PowerShell JSON files with BOM:** `auditbrowser` reads JSON inputs with `utf-8-sig`, so files created via PowerShell 5.1 `Set-Content -Encoding UTF8` work out of the box.

---

## Development and testing

```bash
pip install -e ".[dev]"
ruff check src tests
pytest -q
```

Test coverage includes: read-only guard allow/deny lists, WebSocket framing & disconnect safety, live local multi-tab HTTP+WS mock CDP server with duplicate titles and fault isolation, `basic`/`strict` redaction + currency-vs-phone safety + stats, structured & ARIA extraction, SPA hydration wait & drift detection, cell-level table diffs, EN/VI spec synthesis & cross-currency safety, web table ISO schema validation, deterministic bundles, 64 KiB chunked tamper pinpointing, Merkle inclusion proofs, stdlib verifier compatibility, `BundleIntegrityMonitor` / `IntegrityWatchDaemon`, UTF-8 BOM CLI resilience, README anchor/link integrity, and standalone repository hygiene.

---

## License

MIT License. Copyright (c) 2026 minhchi002. See [LICENSE](LICENSE).
