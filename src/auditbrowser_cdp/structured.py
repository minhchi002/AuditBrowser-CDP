"""Structured, strictly read-only page extraction (headings, meta, links, forms, tables, JSON-LD, AX)."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from auditbrowser_cdp.redaction import SENSITIVE_KEY_RE, Redactor

# Exact allowlisted read-only expression. It only reads public DOM structure and never touches
# cookies, storage, network APIs, focus, or page state.
SAFE_PAGE_STRUCTURE_JS = r"""(() => {
  const clean = (s, n = 240) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, n);
  const badKey = (k) => /cookie|token|session|csrf|password|passwd|pwd|secret|auth|api[_-]?key|jwt|otp|cvv|cvc|pin|credential/i.test(String(k || ''));
  const out = {ready_state: clean(document.readyState || 'complete', 24), title: clean(document.title, 200), url: clean(window.location ? window.location.href : '', 500), description: '', headings: [], meta: {}, links: [], forms: [], tables: [], key_values: {}, json_ld: []};
  try {
    const meta = {};
    for (const el of Array.from(document.querySelectorAll('meta[property],meta[name],meta[itemprop]')).slice(0, 60)) {
      const k = clean(el.getAttribute('property') || el.getAttribute('name') || el.getAttribute('itemprop'), 64).toLowerCase();
      const v = clean(el.getAttribute('content'), 240);
      if (k && v && !badKey(k) && !(k in meta)) meta[k] = v;
    }
    out.meta = meta;
    out.description = clean(meta['og:description'] || meta['description'] || (document.querySelector('[itemprop="description"],main p,article p') || {}).innerText || '', 320);
    out.headings = Array.from(document.querySelectorAll('h1,h2,h3')).slice(0, 20).map((h) => clean(h.innerText || h.textContent, 160)).filter(Boolean);
    const seen = new Set();
    for (const a of Array.from(document.querySelectorAll('a[href]')).slice(0, 300)) {
      if (out.links.length >= 80) break;
      let href = '';
      try { href = new URL(a.getAttribute('href'), window.location.href).href; } catch (_) { continue; }
      if (!/^https?:/i.test(href)) continue;
      const text = clean(a.innerText || a.textContent || a.getAttribute('aria-label') || '', 120);
      const key = href + '|' + text;
      if (seen.has(key)) continue;
      seen.add(key);
      out.links.push({text: text, href: href.slice(0, 500)});
    }
    for (const f of Array.from(document.querySelectorAll('form')).slice(0, 10)) {
      let action = '';
      try { action = f.getAttribute('action') ? new URL(f.getAttribute('action'), window.location.href).href.slice(0, 400) : ''; } catch (_) { action = ''; }
      const fields = [];
      for (const el of Array.from(f.querySelectorAll('input,select,textarea')).slice(0, 40)) {
        const tag = el.tagName.toLowerCase();
        const type = clean(el.getAttribute('type') || (tag === 'input' ? 'text' : tag), 24).toLowerCase();
        const name = clean(el.getAttribute('name') || el.id || '', 64);
        if (!name) continue;
        if (type === 'password') { fields.push({tag: tag, type: type, name: name, value_redacted: true}); continue; }
        if (badKey(name)) continue;
        fields.push({tag: tag, type: type, name: name});
      }
      out.forms.push({action: action, method: clean(f.getAttribute('method') || 'get', 12).toLowerCase(), fields: fields});
    }
    const kvs = {};
    const addKv = (k, v) => {
      const ck = clean(k, 72).replace(/[:]+$/, '').trim();
      const cv = clean(v, 200);
      if (!ck || !cv || ck.length < 2 || ck.length > 72 || ck.toLowerCase() === cv.toLowerCase() || badKey(ck) || Object.keys(kvs).length >= 60 || (ck in kvs)) return;
      kvs[ck] = cv;
    };
    for (const dl of Array.from(document.querySelectorAll('dl')).slice(0, 20)) {
      const dts = Array.from(dl.querySelectorAll('dt')).slice(0, 30);
      const dds = Array.from(dl.querySelectorAll('dd')).slice(0, 30);
      const n = Math.min(dts.length, dds.length);
      for (let i = 0; i < n; i++) addKv(dts[i].innerText, dds[i].innerText);
    }
    for (const row of Array.from(document.querySelectorAll('tr')).slice(0, 150)) {
      const cells = row.querySelectorAll(':scope > th, :scope > td');
      if (cells.length === 2) addKv(cells[0].innerText, cells[1].innerText);
    }
    for (const row of Array.from(document.querySelectorAll('li, [class*="spec"], [class*="param"], [class*="attr"]')).slice(0, 120)) {
      const kids = row.querySelectorAll(':scope > span, :scope > div');
      if (kids.length === 2) addKv(kids[0].innerText, kids[1].innerText);
    }
    if (!('Price' in kvs) && !('Giá bán' in kvs)) {
      for (const pEl of Array.from(document.querySelectorAll('[itemprop="price"], [data-price]')).slice(0, 10)) {
        const pv = clean(pEl.getAttribute('content') || pEl.getAttribute('data-price') || pEl.innerText, 80);
        if (pv && /\d/.test(pv)) { addKv('Price', pv); break; }
      }
    }
    out.key_values = kvs;
    for (const tbl of Array.from(document.querySelectorAll('table')).slice(0, 10)) {
      const capEl = tbl.querySelector('caption');
      const caption = capEl ? clean(capEl.innerText, 120) : '';
      const theadRows = Array.from(tbl.querySelectorAll('thead tr')).slice(0, 2);
      let headers = [];
      if (theadRows.length) headers = Array.from(theadRows[theadRows.length - 1].querySelectorAll('th,td')).slice(0, 12).map((c) => clean(c.innerText, 100));
      const rawRows = Array.from(tbl.querySelectorAll('tr')).slice(0, 35).map((tr) => Array.from(tr.querySelectorAll(':scope > th, :scope > td')).slice(0, 12).map((td) => clean(td.innerText, 140))).filter((r) => r.some(Boolean));
      if (!headers.length && rawRows.length >= 2) {
        const firstTr = tbl.querySelector('tr');
        if (firstTr && firstTr.querySelectorAll(':scope > th').length >= 1 && firstTr.querySelectorAll(':scope > td').length === 0) { headers = rawRows[0]; rawRows.shift(); }
      } else if (headers.length && rawRows.length && JSON.stringify(rawRows[0]) === JSON.stringify(headers)) { rawRows.shift(); }
      if (rawRows.length) out.tables.push({table_index: out.tables.length + 1, caption: caption, headers: headers, rows: rawRows.slice(0, 30), row_count: rawRows.length, col_count: Math.max(headers.length, ...rawRows.map((r) => r.length))});
    }
    for (const ariaTbl of Array.from(document.querySelectorAll('[role="table"], [role="grid"]')).slice(0, 6)) {
      if (ariaTbl.tagName === 'TABLE' || out.tables.length >= 10) continue;
      const caption = clean(ariaTbl.getAttribute('aria-label') || '', 120);
      const roleRows = Array.from(ariaTbl.querySelectorAll('[role="row"]')).slice(0, 35);
      let headers = [];
      const bodyRows = [];
      for (const rr of roleRows) {
        const hdrCells = Array.from(rr.querySelectorAll('[role="columnheader"]')).slice(0, 12).map((c) => clean(c.innerText, 100));
        if (hdrCells.length && !headers.length) { headers = hdrCells; continue; }
        const dataCells = Array.from(rr.querySelectorAll('[role="rowheader"], [role="cell"], [role="gridcell"]')).slice(0, 12).map((c) => clean(c.innerText, 140));
        if (dataCells.some(Boolean)) bodyRows.push(dataCells);
      }
      if (bodyRows.length) out.tables.push({table_index: out.tables.length + 1, caption: caption, headers: headers, rows: bodyRows.slice(0, 30), row_count: bodyRows.length, col_count: Math.max(headers.length, ...bodyRows.map((r) => r.length))});
    }
    for (const sc of Array.from(document.querySelectorAll('script[type="application/ld+json"]')).slice(0, 6)) {
      const raw = String(sc.textContent || '').trim();
      if (!raw || raw.length > 65536) continue;
      try { out.json_ld.push(JSON.parse(raw)); } catch (_) {}
    }
  } catch (_) {}
  return JSON.stringify(out);
})()"""

EMPTY_PAGE_STRUCTURE: dict[str, Any] = {
    "ready_state": "",
    "title": "",
    "url": "",
    "description": "",
    "headings": [],
    "meta": {},
    "links": [],
    "forms": [],
    "tables": [],
    "key_values": {},
    "json_ld": [],
    "accessibility": {},
    "drift_detected": False,
    "drift_reason": "",
}

# Built-in read-only browser environment & challenge-gate audit expression.
# Never mutates DOM/state, never writes cookies/storage, never patches properties.
SAFE_ENV_AUDIT_JS = r"""(() => {
  const clean = (s, n = 240) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, n);
  const out = {
    title: clean(document.title, 200),
    url: clean(window.location ? window.location.href : '', 500),
    ready_state: clean(document.readyState || 'complete', 24),
    navigator: {},
    window: {},
    webgl: {available: false, vendor: '', renderer: ''},
    security: {},
    challenge_signals: {
      recaptcha_iframe: false,
      hcaptcha_iframe: false,
      turnstile_widget: false,
      cf_challenge_dom: false,
      challenge_title: false
    }
  };
  try {
    const n = window.navigator || {};
    const uaData = n.userAgentData ? {
      brands: Array.isArray(n.userAgentData.brands) ? n.userAgentData.brands.slice(0, 8).map((b) => ({brand: clean(b.brand, 64), version: clean(b.version, 32)})) : [],
      mobile: Boolean(n.userAgentData.mobile),
      platform: clean(n.userAgentData.platform, 64)
    } : null;
    out.navigator = {
      webdriver: Boolean(n.webdriver),
      user_agent: clean(n.userAgent, 300),
      platform: clean(n.platform, 64),
      language: clean(n.language, 32),
      languages: Array.isArray(n.languages) ? n.languages.slice(0, 10).map((l) => clean(l, 32)) : [],
      cookie_enabled: Boolean(n.cookieEnabled),
      pdf_viewer_enabled: typeof n.pdfViewerEnabled === 'boolean' ? n.pdfViewerEnabled : null,
      hardware_concurrency: Number(n.hardwareConcurrency || 0),
      device_memory: Number(n.deviceMemory || 0),
      max_touch_points: Number(n.maxTouchPoints || 0),
      plugins_count: n.plugins ? Number(n.plugins.length || 0) : 0,
      mime_types_count: n.mimeTypes ? Number(n.mimeTypes.length || 0) : 0,
      ua_data: uaData
    };
  } catch (_) {}
  try {
    const s = window.screen || {};
    let tz = '';
    try { tz = clean(Intl.DateTimeFormat().resolvedOptions().timeZone, 64); } catch (_) {}
    let notif = '';
    try { notif = window.Notification ? clean(window.Notification.permission, 24) : ''; } catch (_) {}
    out.window = {
      has_chrome_object: Boolean(window.chrome),
      has_chrome_runtime: Boolean(window.chrome && window.chrome.runtime),
      outer_width: Number(window.outerWidth || 0),
      outer_height: Number(window.outerHeight || 0),
      inner_width: Number(window.innerWidth || 0),
      inner_height: Number(window.innerHeight || 0),
      device_pixel_ratio: Number(window.devicePixelRatio || 1),
      screen_width: Number(s.width || 0),
      screen_height: Number(s.height || 0),
      color_depth: Number(s.colorDepth || 0),
      timezone: tz,
      notification_permission: notif,
      visibility_state: clean(document.visibilityState || '', 24),
      has_focus: typeof document.hasFocus === 'function' ? Boolean(document.hasFocus()) : false
    };
  } catch (_) {}
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (gl) {
      out.webgl.available = true;
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        out.webgl.vendor = clean(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL), 120);
        out.webgl.renderer = clean(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL), 160);
      } else {
        out.webgl.vendor = clean(gl.getParameter(gl.VENDOR), 120);
        out.webgl.renderer = clean(gl.getParameter(gl.RENDERER), 160);
      }
    }
  } catch (_) {}
  try {
    const refMeta = document.querySelector('meta[name="referrer"]');
    out.security = {
      is_secure_context: Boolean(window.isSecureContext),
      protocol: clean(window.location ? window.location.protocol : '', 16),
      csp_meta_present: Boolean(document.querySelector('meta[http-equiv="Content-Security-Policy" i]')),
      referrer_policy: refMeta ? clean(refMeta.getAttribute('content'), 64) : '',
      cross_origin_isolated: Boolean(window.crossOriginIsolated),
      iframe_count: document.querySelectorAll('iframe').length,
      password_field_count: document.querySelectorAll('input[type="password" i]').length
    };
  } catch (_) {}
  try {
    const iframes = Array.from(document.querySelectorAll('iframe'));
    const recaptcha = iframes.some((f) => /recaptcha|google\.com\/recaptcha/i.test(String(f.getAttribute('src') || '') + ' ' + String(f.getAttribute('title') || '')))
      || Boolean(document.querySelector('.g-recaptcha, [data-sitekey][class*="recaptcha" i]'));
    const hcaptcha = iframes.some((f) => /hcaptcha/i.test(String(f.getAttribute('src') || '') + ' ' + String(f.getAttribute('title') || '')))
      || Boolean(document.querySelector('.h-captcha, [data-hcaptcha-widget-id]'));
    const turnstile = Boolean(document.querySelector('.cf-turnstile, [data-turnstile-callback], iframe[src*="challenges.cloudflare.com"]'));
    const cfDom = Boolean(document.querySelector('#challenge-running, #cf-challenge-running, #challenge-form, #challenge-stage'));
    const titleStr = clean(document.title, 200);
    const challengeTitle = /just a moment|attention required|verify you are human|security check|access denied|robot check/i.test(titleStr);
    out.challenge_signals = {
      recaptcha_iframe: recaptcha,
      hcaptcha_iframe: hcaptcha,
      turnstile_widget: turnstile,
      cf_challenge_dom: cfDom,
      challenge_title: challengeTitle
    };
  } catch (_) {}
  return JSON.stringify(out);
})()"""

# Built-in read-only window globals & framework state root inspector (omits sensitive key names).
SAFE_WINDOW_GLOBALS_JS = r"""(() => {
  const badKey = /token|secret|password|passwd|pwd|auth|cookie|csrf|xsrf|api[_-]?key|jwt|session|pin|otp|cvv|cvc|credential/i;
  const knownRoots = ['__NEXT_DATA__', '__NUXT__', '__APOLLO_STATE__', '__REDUX_DEVTOOLS_EXTENSION__', '__INITIAL_STATE__', '__REACT_DEVTOOLS_GLOBAL_HOOK__'];
  const framework_roots = knownRoots.filter((k) => { try { return typeof window[k] !== 'undefined'; } catch (_) { return false; } });
  const skip = new Set(['window', 'self', 'document', 'name', 'location', 'customElements', 'history', 'navigation', 'locationbar', 'menubar', 'personalbar', 'scrollbars', 'statusbar', 'toolbar', 'status', 'closed', 'frames', 'length', 'top', 'opener', 'parent', 'frameElement', 'navigator', 'origin', 'external', 'screen', 'innerWidth', 'innerHeight', 'scrollX', 'pageXOffset', 'scrollY', 'pageYOffset', 'visualViewport', 'screenX', 'screenY', 'outerWidth', 'outerHeight', 'devicePixelRatio', 'clientInformation', 'screenLeft', 'screenTop', 'styleMedia', 'isSecureContext', 'trustedTypes', 'performance', 'crypto', 'indexedDB', 'localStorage', 'sessionStorage', 'chrome', 'caches', 'console', 'fetch', 'alert', 'confirm', 'prompt']);
  const custom_globals = [];
  try {
    const names = Object.getOwnPropertyNames(window);
    for (const key of names) {
      if (custom_globals.length >= 80) break;
      if (skip.has(key) || /^on[a-z]+$/.test(key) || badKey.test(key)) continue;
      if (/^[A-Z][A-Za-z0-9]*(?:Event|Element|Error|Array|Buffer|Observer|Controller|Manager|Store|Stream|Registry|List|Map|Set|Node|Style|Media|HTML|SVG|CSS|WebGL|Audio|Canvas|URL)$/.test(key)) continue;
      let val;
      try { val = window[key]; } catch (_) { continue; }
      const kind = val === null ? 'null' : (Array.isArray(val) ? 'array' : typeof val);
      if (kind === 'undefined') continue;
      let key_sample = [];
      if (kind === 'object' && val) {
        try {
          key_sample = Object.keys(val).filter((k) => !badKey.test(k)).slice(0, 8);
        } catch (_) {}
      }
      custom_globals.push({name: String(key).slice(0, 80), kind, key_sample});
    }
  } catch (_) {}
  const custom_element_tags = [];
  try {
    const seen = new Set();
    for (const el of Array.from(document.querySelectorAll('*')).slice(0, 1200)) {
      const tag = String(el.tagName || '').toLowerCase();
      if (tag.includes('-') && !seen.has(tag)) {
        seen.add(tag);
        custom_element_tags.push(tag);
        if (custom_element_tags.length >= 40) break;
      }
    }
  } catch (_) {}
  return JSON.stringify({custom_globals, framework_roots, custom_element_tags});
})()"""

# Built-in read-only interactive element enumerator with enclosing container context.
SAFE_INTERACTIVE_TARGETS_JS = r"""(() => {
  const clean = (s, n = 140) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim().slice(0, n);
  const badKey = /pass(?:word|wd|code)?|secret|token|auth|api[_-]?key|cvv|cvc|otp|pin|card[_-]?number|cc-number|current-password|new-password/i;
  const selector = 'button, a[href], input, select, textarea, [role="button"], [role="link"], [role="tab"], [role="checkbox"], [role="switch"], [role="menuitem"], [contenteditable="true"]';
  const getContainer = (el) => {
    let cur = el.parentElement;
    for (let d = 0; d < 6 && cur; d++) {
      const tag = cur.tagName.toLowerCase();
      if (tag === 'fieldset') {
        const leg = cur.querySelector('legend');
        if (leg && clean(leg.innerText, 80)) return clean(leg.innerText, 80);
      }
      const aria = clean(cur.getAttribute('aria-label') || '', 80);
      if (aria) return aria;
      const role = clean(cur.getAttribute('role') || '', 24).toLowerCase();
      if (['dialog', 'group', 'region', 'form', 'main', 'navigation'].includes(role) || ['dialog', 'form', 'section', 'article'].includes(tag)) {
        const h = cur.querySelector('h1, h2, h3, h4, legend');
        const hTxt = h ? clean(h.innerText, 80) : '';
        if (hTxt) return hTxt;
      }
      cur = cur.parentElement;
    }
    return '';
  };
  const targets = [];
  const active = document.activeElement;
  for (const el of Array.from(document.querySelectorAll(selector)).slice(0, 240)) {
    if (targets.length >= 120) break;
    const rect = el.getBoundingClientRect();
    if (!rect || rect.width < 4 || rect.height < 4) continue;
    const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
    if (style && (style.visibility === 'hidden' || style.display === 'none' || Number(style.opacity || '1') === 0)) continue;
    const tag = el.tagName.toLowerCase();
    const inputType = tag === 'input' ? clean(el.getAttribute('type') || 'text', 24).toLowerCase() : '';
    const nameAttr = clean(el.getAttribute('name') || el.id || '', 80);
    const acAttr = clean(el.getAttribute('autocomplete') || '', 48);
    let labelTxt = clean(el.getAttribute('aria-label') || '', 120);
    if (!labelTxt && el.id) {
      try {
        const lblEl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (lblEl) labelTxt = clean(lblEl.innerText, 120);
      } catch (_) {}
    }
    if (!labelTxt) labelTxt = clean(el.innerText || el.textContent || el.getAttribute('placeholder') || el.getAttribute('title') || nameAttr, 120);
    const role = clean(el.getAttribute('role') || (tag === 'a' ? 'link' : (tag === 'button' ? 'button' : (tag === 'input' ? inputType || 'textbox' : tag))), 32).toLowerCase();
    const disabled = Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true');
    const sensitive = inputType === 'password' || badKey.test(nameAttr) || badKey.test(acAttr);
    const valueLen = typeof el.value === 'string' ? el.value.length : (el.isContentEditable ? String(el.innerText || '').length : 0);
    targets.push({
      target_id: `t-${targets.length + 1}`,
      tag,
      role,
      input_type: inputType,
      name: nameAttr,
      label: labelTxt,
      container: getContainer(el),
      bbox: {x: Math.round(rect.x * 10) / 10, y: Math.round(rect.y * 10) / 10, width: Math.round(rect.width * 10) / 10, height: Math.round(rect.height * 10) / 10},
      disabled,
      sensitive,
      focused: active === el,
      value_length: valueLen
    });
  }
  return JSON.stringify({
    url: clean(window.location ? window.location.href : '', 500),
    title: clean(document.title, 200),
    scroll_x: Math.round(Number(window.scrollX || 0)),
    scroll_y: Math.round(Number(window.scrollY || 0)),
    inner_width: Math.round(Number(window.innerWidth || 0)),
    inner_height: Math.round(Number(window.innerHeight || 0)),
    targets
  });
})()"""

SAFE_PROTOTYPE_EXPRESSIONS: frozenset[str] = frozenset(
    {
        "Object.prototype",
        "Array.prototype",
        "Map.prototype",
        "Set.prototype",
        "Promise.prototype",
        "WebSocket.prototype",
        "XMLHttpRequest.prototype",
        "EventTarget.prototype",
        "AbortController.prototype",
        "URL.prototype",
        "Error.prototype",
    }
)


def _clean_text(redactor: Redactor, value: Any, *, max_len: int = 300) -> str:
    return redactor.scrub_text(" ".join(str(value or "").split()), max_len=max_len)


def _clean_url(redactor: Redactor, value: Any, *, max_len: int = 500) -> str:
    return redactor.scrub_url(str(value or "").strip())[:max_len]


def _scrub_nested(redactor: Redactor, value: Any, *, depth: int = 0, max_depth: int = 6) -> Any:
    if depth > max_depth:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for idx, (key, item) in enumerate(value.items()):
            if idx >= 60:
                break
            key_text = _clean_text(redactor, key, max_len=64)
            if not key_text:
                continue
            if SENSITIVE_KEY_RE.search(str(key)):
                out[key_text] = redactor.mask_value(item) if item not in (None, "") else ""
            else:
                out[key_text] = _scrub_nested(redactor, item, depth=depth + 1, max_depth=max_depth)
        return out
    if isinstance(value, list):
        return [_scrub_nested(redactor, item, depth=depth + 1, max_depth=max_depth) for item in value[:50]]
    if isinstance(value, str):
        if value.startswith(("http://", "https://")):
            return _clean_url(redactor, value, max_len=400)
        return _clean_text(redactor, value, max_len=300)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _clean_text(redactor, value, max_len=300)


def normalize_page_structure(
    raw: Any,
    redactor: Redactor,
    *,
    max_text_length: int = 300,
) -> dict[str, Any]:
    """Normalize and redact structured page data returned by SAFE_PAGE_STRUCTURE_JS."""
    data = raw if isinstance(raw, dict) else {}
    max_len = max(40, int(max_text_length))

    def text(value: Any) -> str:
        return _clean_text(redactor, value, max_len=max_len)

    def url(value: Any) -> str:
        return _clean_url(redactor, value, max_len=500)

    headings: list[str] = []
    for item in data.get("headings") or []:
        cleaned = text(item)
        if cleaned:
            headings.append(cleaned)
        if len(headings) >= 20:
            break

    meta: dict[str, str] = {}
    for idx, (key, value) in enumerate((data.get("meta") or {}).items()):
        if idx >= 60:
            break
        key_text = str(key or "").strip().lower()[:64]
        if not key_text or SENSITIVE_KEY_RE.search(key_text):
            continue
        meta[key_text] = text(value)

    links: list[dict[str, str]] = []
    for item in data.get("links") or []:
        if not isinstance(item, dict) or len(links) >= 80:
            continue
        href = url(item.get("href"))
        if not href:
            continue
        links.append({"text": text(item.get("text")), "href": href})

    forms: list[dict[str, Any]] = []
    for form in data.get("forms") or []:
        if not isinstance(form, dict) or len(forms) >= 10:
            continue
        fields: list[dict[str, Any]] = []
        for field in form.get("fields") or []:
            if not isinstance(field, dict) or len(fields) >= 40:
                continue
            name = str(field.get("name") or "").strip()[:64]
            field_type = str(field.get("type") or "").strip().casefold()[:24]
            if not name:
                continue
            entry: dict[str, Any] = {
                "tag": str(field.get("tag") or "").strip().casefold()[:16],
                "type": field_type,
                "name": name,
            }
            if field_type == "password":
                entry["value_redacted"] = True
                fields.append(entry)
                continue
            if SENSITIVE_KEY_RE.search(name):
                continue
            fields.append(entry)
        forms.append(
            {
                "action": url(form.get("action")),
                "method": str(form.get("method") or "get").strip().casefold()[:12],
                "fields": fields,
            }
        )

    key_values: dict[str, str] = {}
    for idx, (key, value) in enumerate((data.get("key_values") or {}).items()):
        if idx >= 60:
            break
        key_text = text(key)[:72]
        if not key_text or SENSITIVE_KEY_RE.search(str(key)):
            continue
        key_values[key_text] = text(value)

    tables: list[dict[str, Any]] = []
    for table in data.get("tables") or []:
        if not isinstance(table, dict) or len(tables) >= 10:
            continue
        headers = [text(cell)[:140] for cell in (table.get("headers") or [])[:12]]
        rows: list[list[str]] = []
        for row in table.get("rows") or []:
            if len(rows) >= 30:
                break
            if not isinstance(row, list):
                continue
            rows.append([text(cell)[:160] for cell in row[:12]])
        if not rows:
            continue
        tables.append(
            {
                "table_index": len(tables) + 1,
                "caption": text(table.get("caption"))[:120],
                "headers": headers,
                "rows": rows,
                "row_count": int(table.get("row_count") or len(rows)),
                "col_count": max(len(headers), max((len(r) for r in rows), default=0)),
            }
        )

    json_ld: list[Any] = []
    for item in data.get("json_ld") or []:
        if len(json_ld) >= 6:
            break
        json_ld.append(_scrub_nested(redactor, item))

    return {
        "ready_state": str(data.get("ready_state") or "").strip().casefold()[:24],
        "title": text(data.get("title"))[:200],
        "url": url(data.get("url")),
        "description": text(data.get("description"))[:320],
        "headings": headings,
        "meta": meta,
        "links": links,
        "forms": forms,
        "tables": tables,
        "key_values": key_values,
        "json_ld": json_ld,
        "accessibility": {},
        "drift_detected": False,
        "drift_reason": "",
    }


def summarize_accessibility(payload: Any, redactor: Redactor, *, max_nodes: int = 4000) -> dict[str, Any]:
    """Summarize Accessibility.getFullAXTree without retaining full tree content."""
    nodes = payload.get("nodes") if isinstance(payload, dict) else None
    if not isinstance(nodes, list):
        return {}
    role_counts: dict[str, int] = {}
    landmarks: list[dict[str, str]] = []
    headings: list[str] = []
    unnamed_interactive = 0
    ignored = 0
    truncated = False
    interactive_roles = {
        "button",
        "link",
        "textbox",
        "checkbox",
        "radio",
        "combobox",
        "menuitem",
        "switch",
        "slider",
        "tab",
        "searchbox",
        "spinbutton",
    }
    landmark_roles = {"banner", "main", "navigation", "contentinfo", "complementary", "search", "region", "form"}
    for node in nodes[:max_nodes]:
        if not isinstance(node, dict):
            continue
        role_obj = node.get("role") if isinstance(node.get("role"), dict) else {}
        name_obj = node.get("name") if isinstance(node.get("name"), dict) else {}
        role = str(role_obj.get("value") or "").strip().casefold()
        if not role:
            continue
        if node.get("ignored"):
            ignored += 1
            continue
        role_counts[role] = role_counts.get(role, 0) + 1
        name = _clean_text(redactor, name_obj.get("value"), max_len=160)
        if role in landmark_roles and name and len(landmarks) < 30:
            landmarks.append({"role": role, "name": name})
        if role == "heading" and name and len(headings) < 30:
            headings.append(name)
        if role in interactive_roles and not name:
            unnamed_interactive += 1
    if len(nodes) > max_nodes:
        truncated = True
    top_roles = dict(sorted(role_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:25])
    return {
        "node_count": len(nodes),
        "roles": top_roles,
        "landmarks": landmarks,
        "headings": headings,
        "unnamed_interactive_count": unnamed_interactive,
        "ignored_count": ignored,
        "truncated": truncated,
    }


def _normalize_url_identity(raw_url: str) -> str:
    try:
        parts = urlsplit(str(raw_url or "").strip())
    except Exception:
        return str(raw_url or "").strip().casefold()
    if not parts.scheme or not parts.hostname:
        return str(raw_url or "").strip().casefold()
    scheme = parts.scheme.casefold()
    host = parts.hostname.casefold()
    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = f"{host}:{port}" if port and not default_port else host
    path = (parts.path or "/").rstrip("/") or "/"
    query_pairs = sorted(parse_qsl(parts.query, keep_blank_values=True), key=lambda kv: (kv[0], kv[1]))
    query = urlencode(query_pairs, doseq=True)
    return f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")


def detect_page_drift(
    expected_title: str,
    expected_url: str,
    actual_title: str,
    actual_url: str,
) -> tuple[bool, str]:
    """Detect whether the tab navigated/changed between target discovery and live extraction."""
    exp_url = _normalize_url_identity(expected_url)
    act_url = _normalize_url_identity(actual_url)
    if exp_url and act_url and exp_url != act_url:
        return True, "URL changed during capture."
    exp_title = " ".join(str(expected_title or "").split()).casefold()
    act_title = " ".join(str(actual_title or "").split()).casefold()
    if exp_title and act_title and exp_title != act_title:
        exp_words = {word for word in exp_title.replace("-", " ").split() if len(word) >= 3}
        act_words = {word for word in act_title.replace("-", " ").split() if len(word) >= 3}
        if exp_words and act_words and not (exp_words & act_words):
            return True, "Title changed completely during capture."
    return False, ""


def page_fingerprint(page: dict[str, Any]) -> tuple[int, int, int, int]:
    """Coarse content fingerprint used to detect SPA hydration stability."""
    return (
        len(page.get("headings") or []),
        len(page.get("links") or []),
        len(page.get("tables") or []),
        len(page.get("key_values") or {}),
    )
