"""Canonical multi-tab specification, price, and value scorecard synthesis."""

from __future__ import annotations

import re
import time
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from auditbrowser_cdp.snapshot import TabSnapshot, get_tab_palette, get_tab_short_label

MISSING_LABEL = "N/A"

# (spec_id, display_label, normalized_aliases, unit_kind, higher_is_better)
CANONICAL_SPEC_CATALOG: tuple[tuple[str, str, tuple[str, ...], str, bool | None], ...] = (
    (
        "price",
        "Price",
        (
            "price",
            "sale price",
            "current price",
            "offer price",
            "gia",
            "gia ban",
            "gia khuyen mai",
            "gia uu dai",
            "gia hien tai",
            "gia soc",
            "gia online",
            "don gia",
        ),
        "price",
        False,
    ),
    (
        "original_price",
        "Original Price",
        ("original price", "list price", "old price", "msrp", "gia goc", "gia niem yet"),
        "price",
        None,
    ),
    (
        "discount",
        "Discount",
        ("discount", "off", "giam gia", "khuyen mai", "tiet kiem"),
        "percent",
        True,
    ),
    (
        "cpu",
        "CPU / Processor",
        ("cpu", "processor", "chip", "chipset", "soc", "vi xu ly", "bo vi xu ly"),
        "text",
        None,
    ),
    (
        "ram",
        "RAM / Memory",
        ("ram", "memory", "system memory", "bo nho ram", "dung luong ram"),
        "capacity_gb",
        True,
    ),
    (
        "storage",
        "Storage / SSD",
        (
            "storage",
            "ssd",
            "rom",
            "nvme",
            "hard drive",
            "o cung",
            "luu tru",
            "bo nho trong",
            "dung luong luu tru",
        ),
        "capacity_gb",
        True,
    ),
    (
        "gpu",
        "GPU / Graphics",
        ("gpu", "vga", "graphics", "graphics card", "card do hoa", "card man hinh", "do hoa"),
        "text",
        None,
    ),
    (
        "display",
        "Display",
        ("display", "screen", "panel", "man hinh", "kich thuoc man hinh", "cong nghe man hinh", "do phan giai"),
        "text",
        None,
    ),
    (
        "refresh_rate",
        "Refresh Rate",
        ("refresh rate", "tan so quet", "toc do lam tuoi"),
        "hz",
        True,
    ),
    (
        "screen_size",
        "Screen Size",
        ("screen size", "diagonal", "co man hinh", "duong cheo man hinh"),
        "inch",
        None,
    ),
    (
        "battery",
        "Battery",
        ("battery", "battery life", "pin", "dung luong pin", "thoi luong pin"),
        "battery",
        True,
    ),
    (
        "charging",
        "Charging",
        ("charging", "fast charging", "charging power", "adapter", "sac", "sac nhanh", "cong suat sac"),
        "watt",
        True,
    ),
    (
        "camera",
        "Camera",
        ("camera", "main camera", "rear camera", "camera sau", "camera chinh", "do phan giai camera"),
        "mp",
        True,
    ),
    (
        "weight",
        "Weight",
        ("weight", "trong luong", "khoi luong", "can nang"),
        "weight_kg",
        False,
    ),
    (
        "os",
        "Operating System",
        ("os", "operating system", "he dieu hanh"),
        "text",
        None,
    ),
    (
        "ports",
        "Ports / Connectivity",
        ("ports", "connectivity", "wifi", "bluetooth", "cong ket noi", "ket noi"),
        "text",
        None,
    ),
    (
        "warranty",
        "Warranty",
        ("warranty", "bao hanh", "thoi gian bao hanh", "che do bao hanh"),
        "months",
        True,
    ),
    (
        "rating",
        "Rating",
        ("rating", "review score", "stars", "danh gia", "diem danh gia", "sao"),
        "rating",
        True,
    ),
    (
        "brand",
        "Brand",
        ("brand", "manufacturer", "thuong hieu", "hang", "hang san xuat", "nha san xuat"),
        "text",
        None,
    ),
    (
        "availability",
        "Availability",
        ("availability", "stock", "tinh trang", "ton kho", "trang thai hang"),
        "text",
        None,
    ),
    (
        "shipping",
        "Shipping",
        ("shipping", "delivery", "van chuyen", "giao hang", "phi giao hang", "thoi gian giao"),
        "text",
        None,
    ),
)

_SPEC_META: dict[str, tuple[str, str, bool | None]] = {
    spec_id: (label, unit_kind, higher_is_better)
    for spec_id, label, _aliases, unit_kind, higher_is_better in CANONICAL_SPEC_CATALOG
}


def fold_text(text: Any) -> str:
    """Fold Vietnamese diacritics, `đ/Đ`, punctuation, and extra whitespace for matching."""
    raw = str(text or "").replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", raw.casefold())
    no_marks = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    cleaned = re.sub(r"[^a-z0-9]+", " ", no_marks)
    return " ".join(cleaned.split())


_ALIAS_TO_SPEC_ID: list[tuple[str, str]] = sorted(
    [
        (fold_text(alias), spec_id)
        for spec_id, _label, aliases, _unit, _hib in CANONICAL_SPEC_CATALOG
        for alias in aliases
    ],
    key=lambda pair: -len(pair[0]),
)


def _match_canonical_spec(label: str) -> str | None:
    folded = fold_text(label)
    if not folded:
        return None
    for alias, spec_id in _ALIAS_TO_SPEC_ID:
        if folded == alias:
            return spec_id
    for alias, spec_id in _ALIAS_TO_SPEC_ID:
        if len(alias) >= 4 and re.search(rf"(?:^| ){re.escape(alias)}(?: |$)", folded):
            return spec_id
    return None


def _parse_locale_float(num_text: str, *, eu_hint: bool = False) -> float | None:
    s = str(num_text or "").strip()
    if not s:
        return None
    if "." in s and "," in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "." in s:
        parts = s.split(".")
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and eu_hint):
            s = s.replace(".", "")
        elif len(parts) == 2 and len(parts[1]) == 3 and len(parts[0]) <= 3 and int(parts[0] or "0") >= 1:
            # Ambiguous e.g. "1.240" in VND/weight contexts vs decimal 1.250
            if eu_hint:
                s = s.replace(".", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and not eu_hint):
            s = s.replace(",", "")
        else:
            s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return None


_VN_SHORTHAND_RE = re.compile(
    r"(?i)(?<!\w)(\d+(?:[.,]\d+)?)\s*(tỷ|ty|triệu|trieu|tr|nghìn|nghin|k)\b(?:\s*(\d{1,3}))?"
)
_EXPLICIT_PRICE_RE = re.compile(
    r"(?i)(?:(?P<sym_pre>[₫$€£])|(?P<code_pre>\b(?:vnd|vnđ|usd|eur|gbp)\b))?\s*"
    r"(?P<num>\d{1,3}(?:[.,]\d{3})+|\d+(?:[.,]\d+)?)\s*"
    r"(?P<unit>₫|đ|vnd|vnđ|đồng|dong|usd|\$|eur|€|gbp|£)?"
)


def parse_price_value(raw: Any, *, currency_hint: str = "") -> dict[str, Any] | None:
    """Parse international and Vietnamese price strings into `{amount, currency, normalized_display}`."""
    text = " ".join(str(raw or "").split()).strip()
    if not text or not re.search(r"\d", text):
        return None

    low = text.casefold()
    hint = str(currency_hint or "").strip().upper()

    short_m = _VN_SHORTHAND_RE.search(text)
    if short_m:
        base_str = short_m.group(1)
        unit = short_m.group(2).casefold()
        tail = short_m.group(3)
        base_val = _parse_locale_float(base_str, eu_hint=True)
        if base_val is not None:
            if unit in ("tỷ", "ty"):
                mult = 1_000_000_000.0
                tail_mult = 1_000_000.0
            elif unit in ("triệu", "trieu", "tr"):
                mult = 1_000_000.0
                tail_mult = 1_000.0
            else:
                mult = 1_000.0
                tail_mult = 1.0
            amount = base_val * mult
            if tail and "." not in base_str and "," not in base_str:
                amount += float(tail) * tail_mult
            cur = "VND"
            if hint in ("USD", "EUR", "GBP"):
                cur = hint if any(tok in low for tok in ("$", "usd", "€", "eur", "£", "gbp")) else "VND"
            if cur == "VND":
                return {
                    "amount": round(amount, 2),
                    "currency": cur,
                    "normalized_display": f"{int(round(amount)):,} VND".replace(",", "."),
                }

    m = _EXPLICIT_PRICE_RE.search(text)
    if not m:
        return None
    sym_pre = (m.group("sym_pre") or "").strip()
    code_pre = (m.group("code_pre") or "").strip().upper()
    unit_post = (m.group("unit") or "").strip().lower()
    num_raw = m.group("num") or ""

    currency = hint if hint in ("VND", "USD", "EUR", "GBP") else ""
    if sym_pre == "₫" or code_pre in ("VND", "VNĐ") or unit_post in ("₫", "đ", "vnd", "vnđ", "đồng", "dong"):
        currency = "VND"
    elif sym_pre == "$" or code_pre == "USD" or unit_post in ("$", "usd"):
        currency = "USD"
    elif sym_pre == "€" or code_pre == "EUR" or unit_post in ("€", "eur"):
        currency = "EUR"
    elif sym_pre == "£" or code_pre == "GBP" or unit_post in ("£", "gbp"):
        currency = "GBP"

    if not currency:
        return None

    eu_hint = currency in ("VND", "EUR")
    amount = _parse_locale_float(num_raw, eu_hint=eu_hint)
    if amount is None or amount < 0:
        return None

    if currency == "VND":
        display = f"{int(round(amount)):,} VND".replace(",", ".")
    elif currency == "USD":
        display = f"${amount:,.2f}" if (amount % 1) else f"${int(round(amount)):,}"
    elif currency == "EUR":
        display = f"€{amount:,.2f}" if (amount % 1) else f"€{int(round(amount)):,}"
    else:
        display = f"£{amount:,.2f}" if (amount % 1) else f"£{int(round(amount)):,}"

    return {"amount": round(amount, 2), "currency": currency, "normalized_display": display}


def _fmt_num(val: float) -> str:
    if abs(val - round(val)) < 1e-6:
        return str(int(round(val)))
    return f"{val:.2f}".rstrip("0").rstrip(".")


def parse_unit_value(raw: Any, unit_kind: str) -> dict[str, Any] | None:
    """Normalize numeric product specs into canonical units."""
    text = " ".join(str(raw or "").split()).strip()
    if not text:
        return None
    if unit_kind == "price":
        parsed = parse_price_value(text)
        if parsed is None:
            return None
        return {
            "numeric": parsed["amount"],
            "unit": parsed["currency"],
            "normalized_display": parsed["normalized_display"],
        }

    low = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D").casefold())
    low = "".join(ch for ch in low if unicodedata.category(ch) != "Mn")
    if unit_kind == "capacity_gb":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*(tb|gb|mb)\b", low)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        if val is None:
            return None
        unit = m.group(2)
        gb = val * 1024.0 if unit == "tb" else (val / 1024.0 if unit == "mb" else val)
        return {"numeric": round(gb, 2), "unit": "GB", "normalized_display": f"{_fmt_num(gb)} GB"}

    if unit_kind == "weight_kg":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*(kg|g|gram|grams|lb|lbs)\b", low)
        if not m:
            return None
        unit = m.group(2)
        eu_hint = unit in ("g", "gram", "grams") and bool(re.fullmatch(r"\d{1,3}\.\d{3}", m.group(1)))
        val = _parse_locale_float(m.group(1), eu_hint=eu_hint)
        if val is None:
            return None
        if unit in ("g", "gram", "grams"):
            kg = val / 1000.0
        elif unit in ("lb", "lbs"):
            kg = val * 0.45359237
        else:
            kg = val
        return {"numeric": round(kg, 3), "unit": "kg", "normalized_display": f"{kg:.3f}".rstrip("0").rstrip(".") + " kg"}

    if unit_kind == "months":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*(nam|year|years|yr|yrs|thang|month|months|mo)\b", low)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        if val is None:
            return None
        unit = m.group(2)
        months = val * 12.0 if unit in ("nam", "year", "years", "yr", "yrs") else val
        return {"numeric": round(months, 1), "unit": "months", "normalized_display": f"{_fmt_num(months)} months"}

    if unit_kind == "hz":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*hz\b", low)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        return None if val is None else {"numeric": val, "unit": "Hz", "normalized_display": f"{_fmt_num(val)} Hz"}

    if unit_kind == "watt":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*w\b", low)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        return None if val is None else {"numeric": val, "unit": "W", "normalized_display": f"{_fmt_num(val)} W"}

    if unit_kind == "inch":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*(?:inch|inches|in)\b", low) or re.search(r'(\d+(?:[.,]\d+)?)\s*"', text)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        return None if val is None else {"numeric": val, "unit": "in", "normalized_display": f"{_fmt_num(val)} in"}

    if unit_kind == "mp":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*mp\b", low)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        return None if val is None else {"numeric": val, "unit": "MP", "normalized_display": f"{_fmt_num(val)} MP"}

    if unit_kind == "percent":
        m = re.search(r"(\d+(?:[.,]\d+)?)\s*%", text)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        return None if val is None else {"numeric": val, "unit": "%", "normalized_display": f"{_fmt_num(val)}%"}

    if unit_kind == "rating":
        m = re.search(r"(\d+(?:[.,]\d+)?)(?:\s*/\s*(?:5|10))?", text)
        if not m:
            return None
        val = _parse_locale_float(m.group(1), eu_hint=False)
        if val is None or val < 0 or val > 10:
            return None
        return {"numeric": val, "unit": "stars", "normalized_display": f"{_fmt_num(val)}/5" if val <= 5 else _fmt_num(val)}

    if unit_kind == "battery":
        m_wh = re.search(r"(\d+(?:[.,]\d+)?)\s*wh\b", low)
        if m_wh:
            val = _parse_locale_float(m_wh.group(1), eu_hint=False)
            if val is not None:
                return {"numeric": val, "unit": "Wh", "normalized_display": f"{_fmt_num(val)} Wh"}
        m_mah = re.search(r"(\d{1,3}(?:[.,]\d{3})+|\d+(?:[.,]\d+)?)\s*mah\b", low)
        if m_mah:
            raw_num = m_mah.group(1)
            eu_hint = bool(re.fullmatch(r"\d{1,3}\.\d{3}", raw_num))
            val = _parse_locale_float(raw_num, eu_hint=eu_hint)
            if val is not None:
                return {"numeric": val, "unit": "mAh", "normalized_display": f"{int(round(val))} mAh"}
        return None

    return None


def _snapshot_domain(snapshot: TabSnapshot) -> str:
    dom = str((snapshot.metadata or {}).get("domain") or "").strip().lower()
    if dom:
        return dom
    try:
        host = (urlsplit(snapshot.url).hostname or "").strip().lower()
    except Exception:
        return ""
    return host[4:] if host.startswith("www.") else host


def _harvest_json_ld(nodes: Any, out: dict[str, tuple[str, str]]) -> None:
    def _set(key: str, value: Any, source: str = "json_ld") -> None:
        raw = " ".join(str(value or "").split()).strip()
        if raw and key not in out:
            out[key] = (raw, source)

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node[:20]:
                _walk(item)
            return
        if not isinstance(node, dict):
            return
        if "@graph" in node:
            _walk(node["@graph"])
        raw_type = node.get("@type")
        type_str = " ".join(raw_type) if isinstance(raw_type, list) else str(raw_type or "")
        if "product" in type_str.casefold():
            brand = node.get("brand")
            if isinstance(brand, dict):
                _set("Brand", brand.get("name"))
            elif isinstance(brand, str):
                _set("Brand", brand)
            weight = node.get("weight")
            if isinstance(weight, dict):
                wv = weight.get("value")
                wu = weight.get("unitText") or weight.get("unitCode") or ""
                if wv is not None:
                    _set("Weight", f"{wv} {wu}".strip())
            elif weight is not None:
                _set("Weight", weight)
            rating = node.get("aggregateRating")
            if isinstance(rating, dict) and rating.get("ratingValue") is not None:
                _set("Rating", f"{rating.get('ratingValue')}/{rating.get('bestRating') or 5}")
            offers = node.get("offers")
            offer_list = offers if isinstance(offers, list) else ([offers] if isinstance(offers, dict) else [])
            for offer in offer_list[:3]:
                if not isinstance(offer, dict):
                    continue
                cur = str(offer.get("priceCurrency") or "").strip().upper()
                price_val = offer.get("price") if offer.get("price") is not None else offer.get("lowPrice")
                if price_val is not None:
                    _set("Price", f"{price_val} {cur}".strip())
                avail = str(offer.get("availability") or "").strip()
                if avail:
                    _set("Availability", avail.rsplit("/", 1)[-1])
            add_props = node.get("additionalProperty")
            if isinstance(add_props, list):
                for prop in add_props[:40]:
                    if isinstance(prop, dict) and prop.get("name") and prop.get("value") is not None:
                        _set(str(prop["name"]), prop["value"])
        for val in node.values():
            if isinstance(val, (dict, list)):
                _walk(val)

    _walk(nodes)


def extract_snapshot_specs(snapshot: TabSnapshot) -> dict[str, Any]:
    """Extract canonical and custom product/plan specs from one normalized `TabSnapshot`."""
    page = snapshot.page if isinstance(snapshot.page, dict) else {}
    raw_pairs: dict[str, tuple[str, str]] = {}

    def _add(label: str, value: Any, source: str) -> None:
        key = " ".join(str(label or "").split()).strip().rstrip(":：").strip()
        val = " ".join(str(value or "").split()).strip()
        if not key or not val or len(key) > 80:
            return
        if key not in raw_pairs:
            raw_pairs[key] = (val, source)

    _harvest_json_ld(page.get("json_ld") or [], raw_pairs)

    for k, v in (page.get("key_values") or {}).items():
        _add(str(k), v, "key_values")

    _kv_key_headers = frozenset(
        {"key", "name", "feature", "spec", "specification", "property", "attribute", "parameter", "criterion", "thong so", "tieu chi", "thuoc tinh", "ten"}
    )
    for table in page.get("tables") or []:
        if not isinstance(table, dict):
            continue
        headers = [str(h or "").strip() for h in (table.get("headers") or [])]
        rows = [r for r in (table.get("rows") or []) if isinstance(r, list)]
        is_explicit_kv_table = len(headers) == 2 and fold_text(headers[0]) in _kv_key_headers
        if not is_explicit_kv_table and len(rows) == 1 and len(headers) == len(rows[0]) and len(headers) >= 2:
            for hdr, cell in zip(headers, rows[0], strict=False):
                _add(hdr, cell, "table")
        elif is_explicit_kv_table or len(headers) <= 2:
            for row in rows[:30]:
                if len(row) == 2:
                    _add(str(row[0]), row[1], "table")

    meta = page.get("meta") if isinstance(page.get("meta"), dict) else {}
    meta_price = meta.get("product:price:amount") or meta.get("og:price:amount")
    if meta_price:
        meta_cur = str(meta.get("product:price:currency") or meta.get("og:price:currency") or "").strip().upper()
        _add("Price", f"{meta_price} {meta_cur}".strip(), "meta")

    canonical: dict[str, dict[str, Any]] = {}
    custom: dict[str, dict[str, Any]] = {}
    for label, (val, source) in raw_pairs.items():
        spec_id = _match_canonical_spec(label)
        if spec_id is not None:
            if spec_id in canonical:
                continue
            _disp, unit_kind, _hib = _SPEC_META[spec_id]
            parsed = parse_unit_value(val, unit_kind) if unit_kind != "text" else None
            canonical[spec_id] = {
                "raw": val,
                "normalized": parsed["normalized_display"] if parsed else val,
                "numeric": parsed["numeric"] if parsed else None,
                "unit": parsed["unit"] if parsed else "",
                "source": source,
                "label": label,
            }
        else:
            norm_key = fold_text(label)
            if norm_key and norm_key not in custom:
                custom[norm_key] = {
                    "raw": val,
                    "normalized": val,
                    "numeric": None,
                    "unit": "",
                    "source": source,
                    "label": label,
                }
    return {"canonical": canonical, "custom": custom}


def _compute_delta_summary(
    present_cells: list[dict[str, Any]],
    *,
    unit_kind: str,
    higher_is_better: bool | None,
) -> tuple[list[str], str]:
    if len(present_cells) < 2:
        return [], ""
    numeric_cells = [c for c in present_cells if isinstance(c.get("numeric"), (int, float))]
    if len(numeric_cells) < 2:
        unique_vals = {fold_text(c["normalized"]) for c in present_cells}
        return [], (f"{len(unique_vals)} distinct values" if len(unique_vals) > 1 else "identical")
    units = {str(c.get("unit") or "") for c in numeric_cells}
    if len(units) > 1:
        # Cross-currency / mixed-unit guard: never compare raw numbers across incompatible units.
        return [], f"mixed units ({', '.join(sorted(u for u in units if u))})"
    unit = next(iter(units), "")
    vals = [float(c["numeric"]) for c in numeric_cells]
    lo, hi = min(vals), max(vals)
    if abs(hi - lo) < 1e-9:
        return [], "equal"
    best_tabs: list[str] = []
    if higher_is_better is True:
        best_val = hi
        best_tabs = [str(c["label"]) for c in numeric_cells if abs(float(c["numeric"]) - best_val) < 1e-9]
    elif higher_is_better is False:
        best_val = lo
        best_tabs = [str(c["label"]) for c in numeric_cells if abs(float(c["numeric"]) - best_val) < 1e-9]
    diff = hi - lo
    if unit_kind == "price" and unit == "VND":
        delta_text = f"diff {int(round(diff)):,} VND".replace(",", ".")
    elif unit_kind == "price" and unit in ("USD", "EUR", "GBP"):
        sym = {"$": "$", "USD": "$", "EUR": "€", "GBP": "£"}.get(unit, "")
        delta_text = f"diff {sym}{diff:,.2f}" if (diff % 1) else f"diff {sym}{int(round(diff)):,}"
    else:
        delta_text = f"diff {_fmt_num(diff)} {unit}".strip()
    return best_tabs, delta_text


def synthesize_tabs(
    snapshots: list[TabSnapshot],
    *,
    labels: list[str] | None = None,
    criteria: list[str] | None = None,
    failed_tabs: list[dict[str, Any]] | None = None,
    telemetry: dict[str, Any] | None = None,
    generated_at: float | None = None,
) -> dict[str, Any]:
    """Build a canonical color-coded multi-tab comparison matrix and value scorecard."""
    now = float(generated_at if generated_at is not None else time.time())
    col_labels = list(labels) if labels else [get_tab_short_label(i) for i in range(len(snapshots))]
    if len(col_labels) != len(snapshots):
        raise ValueError("labels length must match snapshots length")

    columns: list[dict[str, Any]] = []
    extracted: list[dict[str, Any]] = []
    for idx, snap in enumerate(snapshots):
        palette = get_tab_palette(idx)
        page = snap.page if isinstance(snap.page, dict) else {}
        capture = snap.capture if isinstance(snap.capture, dict) else {}
        tab_uid = str((snap.metadata or {}).get("tab_uid") or f"cdp:{snap.tab_id or idx + 1}")
        columns.append(
            {
                "index": idx,
                "label": col_labels[idx],
                "tab_uid": tab_uid,
                "tab_id": snap.tab_id,
                "snapshot_id": snap.snapshot_id,
                "title": snap.title,
                "url": snap.url,
                "domain": _snapshot_domain(snap),
                "status": "ok",
                "drift_detected": bool(page.get("drift_detected", False)),
                "dom_stable": bool(capture.get("dom_stable", True)),
                "warnings": list(capture.get("warnings") or []),
                "color": palette,
            }
        )
        extracted.append(extract_snapshot_specs(snap))

    criteria_filter: set[str] | None = None
    if criteria:
        criteria_filter = set()
        for c in criteria:
            matched = _match_canonical_spec(c)
            criteria_filter.add(matched if matched else fold_text(c))

    rows: list[dict[str, Any]] = []
    seen_custom: dict[str, str] = {}

    for spec_id, display_label, _aliases, unit_kind, higher_is_better in CANONICAL_SPEC_CATALOG:
        if criteria_filter is not None and spec_id not in criteria_filter and fold_text(display_label) not in criteria_filter:
            continue
        if not any(spec_id in ex["canonical"] for ex in extracted):
            continue
        values: dict[str, dict[str, Any]] = {}
        present_cells: list[dict[str, Any]] = []
        for idx, ex in enumerate(extracted):
            label = col_labels[idx]
            item = ex["canonical"].get(spec_id)
            if item is None:
                values[label] = {
                    "raw": MISSING_LABEL,
                    "normalized": MISSING_LABEL,
                    "numeric": None,
                    "unit": "",
                    "source": "",
                    "missing": True,
                }
            else:
                cell = {
                    "raw": item["raw"],
                    "normalized": item["normalized"],
                    "numeric": item["numeric"],
                    "unit": item["unit"],
                    "source": item["source"],
                    "missing": False,
                }
                values[label] = cell
                present_cells.append({"label": label, **cell})
        norm_set = {fold_text(c["normalized"]) for c in present_cells}
        all_missing = len(present_cells) == 0
        all_equal = not all_missing and len(present_cells) == len(snapshots) and len(norm_set) == 1
        best_tabs, delta_summary = _compute_delta_summary(
            present_cells,
            unit_kind=unit_kind,
            higher_is_better=higher_is_better,
        )
        rows.append(
            {
                "criterion_id": spec_id,
                "label": display_label,
                "canonical": True,
                "unit_kind": unit_kind,
                "higher_is_better": higher_is_better,
                "values": values,
                "all_equal": all_equal,
                "has_difference": not all_equal,
                "best_tabs": best_tabs,
                "delta_summary": delta_summary,
            }
        )

    for ex in extracted:
        for norm_key, item in ex["custom"].items():
            if norm_key not in seen_custom:
                seen_custom[norm_key] = item["label"]

    for norm_key in sorted(seen_custom):
        if criteria_filter is not None and norm_key not in criteria_filter:
            continue
        display_label = seen_custom[norm_key]
        values = {}
        present_cells = []
        for idx, ex in enumerate(extracted):
            label = col_labels[idx]
            item = ex["custom"].get(norm_key)
            if item is None:
                values[label] = {
                    "raw": MISSING_LABEL,
                    "normalized": MISSING_LABEL,
                    "numeric": None,
                    "unit": "",
                    "source": "",
                    "missing": True,
                }
            else:
                cell = {
                    "raw": item["raw"],
                    "normalized": item["normalized"],
                    "numeric": None,
                    "unit": "",
                    "source": item["source"],
                    "missing": False,
                }
                values[label] = cell
                present_cells.append({"label": label, **cell})
        norm_set = {fold_text(c["normalized"]) for c in present_cells}
        all_equal = len(present_cells) == len(snapshots) and len(norm_set) == 1
        rows.append(
            {
                "criterion_id": f"custom:{norm_key.replace(' ', '_')}",
                "label": display_label,
                "canonical": False,
                "unit_kind": "text",
                "higher_is_better": None,
                "values": values,
                "all_equal": all_equal,
                "has_difference": not all_equal,
                "best_tabs": [],
                "delta_summary": "" if all_equal else (f"{len(norm_set)} distinct values" if len(norm_set) > 1 else "partial coverage"),
            }
        )

    total_rows = len(rows)
    scorecard: list[dict[str, Any]] = []
    for col in columns:
        lbl = col["label"]
        present_n = sum(1 for r in rows if not r["values"][lbl]["missing"])
        wins = [r["label"] for r in rows if lbl in r["best_tabs"]]
        coverage_ratio = round(present_n / total_rows, 3) if total_rows > 0 else 0.0
        value_score = round(coverage_ratio * 40.0 + len(wins) * 20.0, 1)
        scorecard.append(
            {
                "label": lbl,
                "tab_uid": col["tab_uid"],
                "title": col["title"],
                "spec_coverage_count": present_n,
                "spec_coverage_total": total_rows,
                "spec_coverage_ratio": coverage_ratio,
                "category_wins": len(wins),
                "winning_criteria": wins,
                "value_score": value_score,
            }
        )
    scorecard.sort(key=lambda item: (-item["value_score"], -item["category_wins"], -item["spec_coverage_count"], item["label"]))

    failed_list = list(failed_tabs or [])
    diff_rows = sum(1 for r in rows if r["has_difference"])
    return {
        "schema_version": 1,
        "type": "multi_tab_synthesis",
        "generated_at": now,
        "columns": columns,
        "rows": rows,
        "failed_tabs": failed_list,
        "scorecard": scorecard,
        "telemetry": dict(telemetry or {}),
        "summary": {
            "tab_count": len(columns),
            "failed_tab_count": len(failed_list),
            "criteria_count": total_rows,
            "differing_criteria_count": diff_rows,
            "canonical_criteria_count": sum(1 for r in rows if r["canonical"]),
            "custom_criteria_count": sum(1 for r in rows if not r["canonical"]),
            "leader_label": scorecard[0]["label"] if scorecard else "",
        },
    }
