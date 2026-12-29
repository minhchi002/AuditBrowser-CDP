"""Tabular schema validation and ISO normalization for extracted web tables."""

from __future__ import annotations

import datetime as dt
import re
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from auditbrowser_cdp.snapshot import TabSnapshot

VALID_DATA_TYPES = frozenset({"string", "integer", "float", "currency", "percent", "date", "boolean"})
_CURRENCY_RE = re.compile(r"(?:vnđ|vnd|đồng|dong|usd|eur|gbp|jpy|[₫$€£¥])|(?<=\d)\s*đ\b", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_YMD_DATE_RE = re.compile(r"^(\d{4})[/\-.](\d{1,2})[/\-.](\d{1,2})(?:[T\s]+\d{1,2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?$")
_NUM_DATE_RE = re.compile(r"^(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2}|\d{4})(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?$")
_VI_DATE_RE = re.compile(
    r"^(?:ngay\s*)?(\d{1,2})(?:[\s/\-.]*(?:thang|thg|th)[\s/\-.]*)(\d{1,2})(?:[\s,/\-.]*(?:nam\s*)?)(\d{4})$"
)
_MONTHS = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}
_EN_MDY_RE = re.compile(r"^([a-z]{3,9})\.?\s+(\d{1,2})\s*,?\s+(\d{4})$")
_EN_DMY_RE = re.compile(r"^(\d{1,2})[\s\-]+([a-z]{3,9})\.?[\s,\-]+(\d{4})$")
_EN_YMD_RE = re.compile(r"^(\d{4})[\s\-]+([a-z]{3,9})\.?[\s\-]+(\d{1,2})$")


def _fold_col(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or "").replace("đ", "d").replace("Đ", "D").casefold())
    stripped = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    return re.sub(r"[^a-z0-9]+", "_", stripped).strip("_")


def _fold_date_text(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or "").replace("đ", "d").replace("Đ", "D").casefold())
    stripped = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    return " ".join(stripped.split())


def _canonical_decimal_str(value: Decimal) -> str:
    normalized = value.normalize()
    text = format(normalized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


def _parse_decimal(raw: str, *, allow_currency: bool = False, allow_percent: bool = False) -> Decimal:
    s = str(raw or "").strip()
    is_vi_currency = bool(re.search(r"(?:vnđ|vnd|đồng|₫)|(?<=\d)\s*đ\b", s, re.IGNORECASE))
    if allow_percent:
        s = s.replace("%", "").strip()
    if allow_currency:
        s = _CURRENCY_RE.sub("", s).strip()
    s = s.replace("\xa0", "").replace(" ", "")
    if not s:
        raise ValueError("empty numeric value")
    if "." in s and "," in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "." in s:
        parts = s.split(".")
        if len(parts) > 2 or (is_vi_currency and len(parts) == 2 and len(parts[1]) == 3):
            s = s.replace(".", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) > 2:
            s = s.replace(",", "")
        elif len(parts) == 2 and len(parts[1]) == 3 and not allow_percent:
            s = s.replace(",", "")
        else:
            s = s.replace(",", ".")
    try:
        dec = Decimal(s)
    except InvalidOperation as exc:
        raise ValueError(f"invalid number: {raw!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"non-finite number: {raw!r}")
    return dec


def _parse_date_iso(raw: str, *, date_order: str = "DMY") -> str:
    s = str(raw or "").strip()
    m_iso = _ISO_DATE_RE.fullmatch(s)
    if m_iso:
        y, mo, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        return dt.date(y, mo, d).isoformat()
    m_ymd = _YMD_DATE_RE.fullmatch(s)
    if m_ymd:
        y, mo, d = int(m_ymd.group(1)), int(m_ymd.group(2)), int(m_ymd.group(3))
        return dt.date(y, mo, d).isoformat()
    m_num = _NUM_DATE_RE.fullmatch(s)
    if m_num:
        a, b, c = int(m_num.group(1)), int(m_num.group(2)), int(m_num.group(3))
        y = (2000 + c) if c < 100 else c
        if date_order.upper() == "MDY":
            mo, d = a, b
        elif date_order.upper() == "YMD":
            y, mo, d = a, b, c
        else:
            d, mo = a, b
        return dt.date(y, mo, d).isoformat()
    folded = _fold_date_text(s)
    m_vi = _VI_DATE_RE.fullmatch(folded)
    if m_vi:
        d, mo, y = int(m_vi.group(1)), int(m_vi.group(2)), int(m_vi.group(3))
        return dt.date(y, mo, d).isoformat()
    m_mdy = _EN_MDY_RE.fullmatch(folded)
    if m_mdy and m_mdy.group(1) in _MONTHS:
        return dt.date(int(m_mdy.group(3)), _MONTHS[m_mdy.group(1)], int(m_mdy.group(2))).isoformat()
    m_dmy = _EN_DMY_RE.fullmatch(folded)
    if m_dmy and m_dmy.group(2) in _MONTHS:
        return dt.date(int(m_dmy.group(3)), _MONTHS[m_dmy.group(2)], int(m_dmy.group(1))).isoformat()
    m_en_ymd = _EN_YMD_RE.fullmatch(folded)
    if m_en_ymd and m_en_ymd.group(2) in _MONTHS:
        return dt.date(int(m_en_ymd.group(1)), _MONTHS[m_en_ymd.group(2)], int(m_en_ymd.group(3))).isoformat()
    raise ValueError(f"invalid calendar date: {raw!r}")


def _parse_bool_iso(raw: str) -> str:
    val = _fold_date_text(raw)
    if val in ("true", "1", "yes", "y", "co", "bat", "on"):
        return "true"
    if val in ("false", "0", "no", "n", "khong", "tat", "off"):
        return "false"
    raise ValueError(f"invalid boolean: {raw!r}")


@dataclass
class FieldRule:
    """Validation and ISO normalization rule for one table column."""

    name: str
    data_type: str = "string"
    required: bool = True
    aliases: list[str] = field(default_factory=list)
    date_order: str = "DMY"
    min_value: Decimal | None = None
    max_value: Decimal | None = None
    min_date: str = ""
    max_date: str = ""
    min_length: int = 0
    max_length: int = 4000
    pattern: str = ""
    allowed_values: list[str] = field(default_factory=list)
    unique: bool = False
    allow_empty: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, default_date_order: str = "DMY") -> FieldRule:
        raw_type = str(data.get("data_type") or data.get("type") or "string").strip().lower()
        type_map = {
            "str": "string",
            "string": "string",
            "text": "string",
            "int": "integer",
            "integer": "integer",
            "float": "float",
            "number": "float",
            "decimal": "float",
            "currency": "currency",
            "money": "currency",
            "percent": "percent",
            "percentage": "percent",
            "date": "date",
            "datetime": "date",
            "bool": "boolean",
            "boolean": "boolean",
        }
        dtype = type_map.get(raw_type, "")
        if dtype not in VALID_DATA_TYPES:
            raise ValueError(f"Unsupported field data_type: {raw_type!r}")
        name = str(data.get("name") or data.get("field") or data.get("column") or "").strip()
        if not name:
            raise ValueError("Each FieldRule requires a non-empty 'name'.")
        order = str(data.get("date_order") or default_date_order or "DMY").strip().upper()
        if order not in ("DMY", "MDY", "YMD"):
            order = "DMY"
        aliases = [str(a).strip() for a in (data.get("aliases") or []) if str(a).strip()]
        allowed = [str(v).strip() for v in (data.get("allowed_values") or data.get("enum") or []) if str(v).strip()]
        return cls(
            name=name,
            data_type=dtype,
            required=bool(data.get("required", True)),
            aliases=aliases,
            date_order=order,
            min_value=Decimal(str(data["min_value"])) if data.get("min_value") is not None else None,
            max_value=Decimal(str(data["max_value"])) if data.get("max_value") is not None else None,
            min_date=str(data.get("min_date") or "").strip(),
            max_date=str(data.get("max_date") or "").strip(),
            min_length=max(0, int(data.get("min_length", 0) or 0)),
            max_length=max(1, int(data.get("max_length", 4000) or 4000)),
            pattern=str(data.get("pattern") or "").strip(),
            allowed_values=allowed,
            unique=bool(data.get("unique", False)),
            allow_empty=bool(data.get("allow_empty", False)),
        )


@dataclass
class TableContract:
    """Data-contract schema governing one extracted web table."""

    fields: list[FieldRule]
    strict_extra_columns: bool = False
    date_order: str = "DMY"
    min_rows: int = 0
    max_rows: int | None = None

    @classmethod
    def from_any(cls, raw: TableContract | dict[str, Any] | list[dict[str, Any]]) -> TableContract:
        if isinstance(raw, TableContract):
            return raw
        if isinstance(raw, list):
            return cls(fields=[FieldRule.from_dict(item) for item in raw if isinstance(item, dict)])
        if isinstance(raw, dict):
            default_order = str(raw.get("date_order") or "DMY").strip().upper()
            if default_order not in ("DMY", "MDY", "YMD"):
                default_order = "DMY"
            raw_fields = raw.get("fields") if "fields" in raw else raw.get("columns")
            fields: list[FieldRule] = []
            if isinstance(raw_fields, dict):
                for fname, spec in raw_fields.items():
                    if isinstance(spec, str):
                        fields.append(FieldRule.from_dict({"name": fname, "type": spec}, default_date_order=default_order))
                    elif isinstance(spec, dict):
                        fields.append(FieldRule.from_dict({"name": fname, **spec}, default_date_order=default_order))
            elif isinstance(raw_fields, list):
                fields = [
                    FieldRule.from_dict(item, default_date_order=default_order)
                    for item in raw_fields
                    if isinstance(item, dict)
                ]
            else:
                raise ValueError("TableContract dict must contain 'fields' or 'columns'.")
            return cls(
                fields=fields,
                strict_extra_columns=bool(raw.get("strict_extra_columns", False)),
                date_order=default_order,
                min_rows=max(0, int(raw.get("min_rows", 0) or 0)),
                max_rows=int(raw["max_rows"]) if raw.get("max_rows") is not None else None,
            )
        raise ValueError("Invalid TableContract specification.")


def _resolve_column_mapping(
    headers: list[str],
    contract: TableContract,
) -> tuple[dict[str, int], list[str], list[str]]:
    header_folded = [_fold_col(h) for h in headers]
    mapping: dict[str, int] = {}
    used_indices: set[int] = set()
    missing_required: list[str] = []
    for rule in contract.fields:
        candidates = [_fold_col(rule.name), *[_fold_col(a) for a in rule.aliases]]
        found_idx: int | None = None
        for cand in candidates:
            if not cand:
                continue
            for idx, h_norm in enumerate(header_folded):
                if idx not in used_indices and h_norm == cand:
                    found_idx = idx
                    break
            if found_idx is not None:
                break
        if found_idx is not None:
            mapping[rule.name] = found_idx
            used_indices.add(found_idx)
        elif rule.required:
            missing_required.append(rule.name)
    extra_columns = [headers[idx] for idx in range(len(headers)) if idx not in used_indices]
    return mapping, missing_required, extra_columns


def validate_table_data(
    headers: list[str],
    rows: list[list[str]],
    contract: TableContract | dict[str, Any] | list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate and ISO-normalize tabular headers/rows against a `TableContract`."""
    schema = TableContract.from_any(contract)
    clean_headers = [str(h or "").strip() for h in headers]
    mapping, missing_required, extra_columns = _resolve_column_mapping(clean_headers, schema)
    violations: list[dict[str, Any]] = []

    for col_name in missing_required:
        violations.append(
            {
                "row_index": None,
                "column": col_name,
                "code": "missing_required_column",
                "message": f"Required column '{col_name}' is missing.",
                "raw": "",
            }
        )
    if schema.strict_extra_columns:
        for col_name in extra_columns:
            violations.append(
                {
                    "row_index": None,
                    "column": col_name,
                    "code": "unexpected_column",
                    "message": f"Unexpected extra column '{col_name}'.",
                    "raw": "",
                }
            )
    if len(rows) < schema.min_rows:
        violations.append(
            {
                "row_index": None,
                "column": "",
                "code": "min_rows_violation",
                "message": f"Row count {len(rows)} is below min_rows {schema.min_rows}.",
                "raw": str(len(rows)),
            }
        )
    if schema.max_rows is not None and len(rows) > schema.max_rows:
        violations.append(
            {
                "row_index": None,
                "column": "",
                "code": "max_rows_violation",
                "message": f"Row count {len(rows)} exceeds max_rows {schema.max_rows}.",
                "raw": str(len(rows)),
            }
        )

    compiled_patterns: dict[str, re.Pattern[str]] = {}
    for rule in schema.fields:
        if rule.pattern:
            compiled_patterns[rule.name] = re.compile(rule.pattern)

    unique_seen: dict[str, set[str]] = {rule.name: set() for rule in schema.fields if rule.unique}
    normalized_rows: list[dict[str, str]] = []

    for row_idx, raw_row in enumerate(rows):
        norm_row: dict[str, str] = {}
        for rule in schema.fields:
            if rule.name not in mapping:
                continue
            col_idx = mapping[rule.name]
            raw_val = "" if col_idx >= len(raw_row) else str(raw_row[col_idx] if raw_row[col_idx] is not None else "").strip()
            if raw_val == "":
                if rule.required and not rule.allow_empty:
                    violations.append(
                        {
                            "row_index": row_idx,
                            "column": rule.name,
                            "code": "empty_required_value",
                            "message": f"Row {row_idx} column '{rule.name}' is empty.",
                            "raw": raw_val,
                        }
                    )
                norm_row[rule.name] = ""
                continue

            norm_val = raw_val
            try:
                if rule.data_type == "integer":
                    dec = _parse_decimal(raw_val, allow_currency=False, allow_percent=False)
                    if dec != dec.to_integral_value():
                        raise ValueError(f"expected integer, got {raw_val!r}")
                    int_dec = dec.to_integral_value()
                    if rule.min_value is not None and int_dec < rule.min_value:
                        raise ValueError(f"{int_dec} < min_value {rule.min_value}")
                    if rule.max_value is not None and int_dec > rule.max_value:
                        raise ValueError(f"{int_dec} > max_value {rule.max_value}")
                    norm_val = str(int(int_dec))
                elif rule.data_type in ("float", "currency", "percent"):
                    dec = _parse_decimal(
                        raw_val,
                        allow_currency=(rule.data_type == "currency"),
                        allow_percent=(rule.data_type == "percent"),
                    )
                    if rule.min_value is not None and dec < rule.min_value:
                        raise ValueError(f"{dec} < min_value {rule.min_value}")
                    if rule.max_value is not None and dec > rule.max_value:
                        raise ValueError(f"{dec} > max_value {rule.max_value}")
                    norm_val = _canonical_decimal_str(dec)
                elif rule.data_type == "date":
                    iso_date = _parse_date_iso(raw_val, date_order=rule.date_order)
                    if rule.min_date and iso_date < rule.min_date:
                        raise ValueError(f"{iso_date} < min_date {rule.min_date}")
                    if rule.max_date and iso_date > rule.max_date:
                        raise ValueError(f"{iso_date} > max_date {rule.max_date}")
                    norm_val = iso_date
                elif rule.data_type == "boolean":
                    norm_val = _parse_bool_iso(raw_val)
                else:
                    if len(raw_val) < rule.min_length:
                        raise ValueError(f"length {len(raw_val)} < min_length {rule.min_length}")
                    if len(raw_val) > rule.max_length:
                        raise ValueError(f"length {len(raw_val)} > max_length {rule.max_length}")
            except ValueError as exc:
                violations.append(
                    {
                        "row_index": row_idx,
                        "column": rule.name,
                        "code": "type_or_range_violation",
                        "message": str(exc),
                        "raw": raw_val,
                    }
                )
                norm_row[rule.name] = raw_val
                continue

            if rule.name in compiled_patterns and not compiled_patterns[rule.name].search(norm_val):
                violations.append(
                    {
                        "row_index": row_idx,
                        "column": rule.name,
                        "code": "pattern_violation",
                        "message": f"Value {norm_val!r} does not match pattern {rule.pattern!r}.",
                        "raw": raw_val,
                    }
                )
            if rule.allowed_values:
                allowed_cf = {v.casefold() for v in rule.allowed_values}
                if norm_val.casefold() not in allowed_cf and raw_val.casefold() not in allowed_cf:
                    violations.append(
                        {
                            "row_index": row_idx,
                            "column": rule.name,
                            "code": "enum_violation",
                            "message": f"Value {raw_val!r} is not in allowed_values.",
                            "raw": raw_val,
                        }
                    )
            if rule.unique:
                if norm_val in unique_seen[rule.name]:
                    violations.append(
                        {
                            "row_index": row_idx,
                            "column": rule.name,
                            "code": "duplicate_value",
                            "message": f"Duplicate value {norm_val!r} in unique column '{rule.name}'.",
                            "raw": raw_val,
                        }
                    )
                else:
                    unique_seen[rule.name].add(norm_val)
            norm_row[rule.name] = norm_val
        normalized_rows.append(norm_row)

    return {
        "ok": len(violations) == 0,
        "row_count": len(rows),
        "column_mapping": {k: clean_headers[v] for k, v in mapping.items()},
        "missing_required_columns": missing_required,
        "extra_columns": extra_columns,
        "violation_count": len(violations),
        "violations": violations,
        "normalized_rows": normalized_rows,
    }


def validate_snapshot_tables(
    snapshot: TabSnapshot | dict[str, Any],
    contract: TableContract | dict[str, Any] | list[dict[str, Any]],
    *,
    table_selector: str | int | None = None,
) -> dict[str, Any]:
    """Validate a table extracted from a `TabSnapshot` (or snapshot dict) against a `TableContract`."""
    schema = TableContract.from_any(contract)
    if isinstance(snapshot, TabSnapshot):
        page = snapshot.page if isinstance(snapshot.page, dict) else {}
        snapshot_id = snapshot.snapshot_id
    elif isinstance(snapshot, dict):
        page = snapshot.get("page") if isinstance(snapshot.get("page"), dict) else {}
        snapshot_id = str(snapshot.get("snapshot_id") or "")
    else:
        raise ValueError("snapshot must be a TabSnapshot or dict.")

    tables = [t for t in (page.get("tables") or []) if isinstance(t, dict)]
    if not tables:
        return {
            "ok": False,
            "snapshot_id": snapshot_id,
            "table_index": None,
            "table_caption": "",
            "row_count": 0,
            "violation_count": 1,
            "violations": [
                {
                    "row_index": None,
                    "column": "",
                    "code": "no_tables_found",
                    "message": "Snapshot contains no extracted tables in page.tables.",
                    "raw": "",
                }
            ],
            "normalized_rows": [],
        }

    chosen: dict[str, Any] | None = None
    if table_selector is not None and str(table_selector).strip() != "":
        sel = str(table_selector).strip()
        if sel.isdigit():
            idx = int(sel) - 1
            if 0 <= idx < len(tables):
                chosen = tables[idx]
        else:
            needle = sel.casefold()
            for tbl in tables:
                if needle in str(tbl.get("caption") or "").casefold():
                    chosen = tbl
                    break
        if chosen is None:
            return {
                "ok": False,
                "snapshot_id": snapshot_id,
                "table_index": None,
                "table_caption": "",
                "row_count": 0,
                "violation_count": 1,
                "violations": [
                    {
                        "row_index": None,
                        "column": "",
                        "code": "table_not_found",
                        "message": f"No table matched selector {table_selector!r}.",
                        "raw": str(table_selector),
                    }
                ],
                "normalized_rows": [],
            }
    else:
        # Auto-select table with the highest matched column overlap against contract.
        best_score = -1
        for tbl in tables:
            headers = [str(h or "") for h in (tbl.get("headers") or [])]
            mapping, _missing, _extra = _resolve_column_mapping(headers, schema)
            if len(mapping) > best_score:
                best_score = len(mapping)
                chosen = tbl
        chosen = chosen or tables[0]

    headers = [str(h or "") for h in (chosen.get("headers") or [])]
    rows = [list(r) for r in (chosen.get("rows") or []) if isinstance(r, list)]
    res = validate_table_data(headers, rows, schema)
    res["snapshot_id"] = snapshot_id
    res["table_index"] = int(chosen.get("table_index") or 1)
    res["table_caption"] = str(chosen.get("caption") or "")
    return res
