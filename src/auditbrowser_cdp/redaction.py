"""Privacy-preserving redaction for DOM, storage, cookies, URLs and logs."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(?:word|wd|code)?|passwd|secret|token|auth(?:orization)?|api[_-]?key|apikey|"
    r"session(?:id|_id)?|jwt|csrf|xsrf|cookie|credential|private[_-]?key|access[_-]?key|"
    r"refresh[_-]?token|signature|otp|cvv|cvc|pin)",
    re.IGNORECASE,
)

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth",
        "authorization",
        "key",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "session",
        "sessionid",
        "sid",
        "jwt",
        "code",
        "signature",
        "sig",
        "csrf",
        "xsrf",
        "cookie",
        "otp",
    }
)

_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}"),
    re.compile(r"\b(?:sk|ak|pk|rk|e2b|ghp|gho|ghs|glpat|agpt|xoxb|xoxp|cfut|hooni|hf_|github_pat_)[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}\b"),
    re.compile(
        r"(?i)\b(password|passwd|pwd|passcode|token|api[_-]?key|secret|client_secret|session(?:id)?|auth|otp|cvv|cvc|pin|csrf|xsrf|x-api-key)"
        r"\s*([=:])\s*([^\s&,;\"']{3,})"
    ),
)

_HEADER_RE = re.compile(
    r"(?i)\b(cookie|set-cookie|authorization|proxy-authorization|x-api-key)\s*[:=]\s*[^\r\n]{4,}"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_WIN_USER_PATH_RE = re.compile(r"(?i)\b[A-Z]:\\Users\\[^\\\s]+")
_WIN_FWD_USER_PATH_RE = re.compile(r"(?i)\b[A-Z]:/Users/[^/\s]+")
_POSIX_USER_PATH_RE = re.compile(r"/(?:home|Users)/[^/\s]+")
_UNC_PATH_RE = re.compile(r"\\\\[A-Za-z0-9_.-]+\\[^\s\\]+(?:\\[^\s\\]+)*")
_CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_IPV6_CANDIDATE_RE = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])")
_MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
_VN_PHONE_RE = re.compile(r"(?<!\d)(?:\+84|0084|0)[\s.-]?(?:3|5|7|8|9|2\d)(?:[\s.-]?\d){8}(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d .()-]{7,}\d)(?!\d)")
_THOUSANDS_GROUPED_RE = re.compile(r"^\d{1,3}(?:[.,]\d{3})+$")
_CURRENCY_SUFFIX_RE = re.compile(r"^\s*(?:₫|đ\b|vnd\b|vnđ\b|đồng\b|dong\b|usd\b|eur\b|gbp\b|\$|€|£)", re.IGNORECASE)
_CURRENCY_PREFIX_RE = re.compile(r"(?:₫|\$|€|£|\bvnd|\bvnđ|\busd|\beur|\bgbp)\s*$", re.IGNORECASE)
_OTP_PHRASE_RE = re.compile(
    r"(?i)\b(otp|one[_-]?time[_-]?code|verification[_-]?code|mã\s+xác\s+(?:nhận|thực)|ma\s+xac\s+(?:nhan|thuc))"
    r"(\s*[:=]\s*[\"']?|\s+)(\d{4,8})([\"']?)\b"
)
_HIGH_ENTROPY_RE = re.compile(r"(?<![\w+-])[A-Za-z0-9_+/=-]{24,}(?![\w-])")
_KEYWORD_SECRET_RE = re.compile(
    r"(?i)\b(?:[A-Za-z0-9]+[-_])?(?:secret|token|password|passwd|passcode|apikey|api[_-]key|credential)[-_][A-Za-z0-9_-]{3,}\b"
)
_REDACTED_TEXT_RE = re.compile(r"^\[REDACTED(?:_[A-Z]+)?(?::[^\]]*)?\]$")


def luhn_valid(digits: str) -> bool:
    total = 0
    reversed_digits = [int(ch) for ch in reversed(digits) if ch.isdigit()]
    if len(reversed_digits) < 13:
        return False
    for idx, value in enumerate(reversed_digits):
        if idx % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_high_entropy_secret(token: str) -> bool:
    if len(token) < 24 or _REDACTED_TEXT_RE.match(token):
        return False
    has_digit = any(ch.isdigit() for ch in token)
    has_alpha = any(ch.isalpha() for ch in token)
    if not (has_digit and has_alpha):
        return False
    classes = sum(
        [
            any(ch.islower() for ch in token),
            any(ch.isupper() for ch in token),
            has_digit,
            any(ch in "+/=" for ch in token),
        ]
    )
    if classes < 2:
        return False
    return _shannon_entropy(token) >= 3.6


def _mask_ipv4(match: re.Match[str]) -> str:
    value = match.group(0)
    if value in ("127.0.0.1", "0.0.0.0"):
        return value
    return "[REDACTED_IP]"


def _mask_phone(match: re.Match[str]) -> str:
    value = match.group(0)
    stripped = value.strip()
    if _IPV4_RE.fullmatch(stripped):
        return value
    if _THOUSANDS_GROUPED_RE.fullmatch(stripped):
        full = match.string
        if _CURRENCY_SUFFIX_RE.match(full[match.end() :]) or _CURRENCY_PREFIX_RE.search(full[: match.start()]):
            return value
    return "[REDACTED_PHONE]"


def _mask_ipv6(match: re.Match[str]) -> str:
    value = match.group(0)
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return value
    if parsed.is_loopback or parsed.is_unspecified:
        return value
    return "[REDACTED_IP]"


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _masked_digest(value: str) -> str:
    return f"[REDACTED:sha256:{sha256_text(value)[:16]}]"


def _masked_text(value: str) -> str:
    return f"[REDACTED_TEXT:sha256:{sha256_text(value)[:16]}]"


class Redactor:
    """Applies optional secret/PII redaction before data is stored or diffed.

    Redaction is enabled by default. `level="basic"` scrubs recognized secrets/PII while
    preserving readable non-sensitive content. `level="strict"` replaces all free-form text,
    URL paths/queries, attribute values and storage values with stable SHA-256 references so
    equality/change detection still works without exposing page content.
    """

    def __init__(self, *, enabled: bool = True, max_text_length: int = 600, level: str = "basic") -> None:
        self.enabled = bool(enabled)
        self.max_text_length = max(40, int(max_text_length))
        clean_level = str(level or "basic").strip().casefold()
        if clean_level not in ("basic", "strict"):
            raise ValueError("redaction level must be 'basic' or 'strict'")
        self.level = clean_level
        self._counts: Counter[str] = Counter()

    def _bump(self, category: str, count: int = 1) -> None:
        if count > 0:
            self._counts[category] += int(count)

    def stats(self) -> dict[str, int]:
        out = dict(sorted(self._counts.items()))
        out["total"] = sum(self._counts.values())
        return out

    def reset_stats(self) -> None:
        self._counts.clear()

    @property
    def strict(self) -> bool:
        return self.enabled and self.level == "strict"

    # ------------------------------------------------------------------ primitives
    def mask_value(self, value: Any, *, sensitive: bool = True) -> str:
        text = "" if value is None else str(value)
        if not self.enabled or not sensitive:
            return text
        if text:
            self._bump("secrets")
            return _masked_digest(text)
        return ""

    def _sub_count(self, pattern: re.Pattern[str], repl: Any, text: str, category: str) -> str:
        updated, count = pattern.subn(repl, text)
        if count:
            self._bump(category, count)
        return updated

    def _scrub_text_basic(self, value: Any, *, max_len: int | None = None) -> str:
        text = "" if value is None else str(value)
        limit = self.max_text_length if max_len is None else max(1, int(max_len))
        if not self.enabled:
            return text[:limit]
        text = self._sub_count(_HEADER_RE, lambda m: f"{m.group(1)}: [REDACTED]", text, "headers")
        text = self._sub_count(_TOKEN_PATTERNS[0], "Bearer [REDACTED]", text, "auth_tokens")
        text = self._sub_count(_TOKEN_PATTERNS[1], "Basic [REDACTED]", text, "auth_tokens")
        text = self._sub_count(_TOKEN_PATTERNS[2], "[REDACTED]", text, "secrets")
        text = self._sub_count(_TOKEN_PATTERNS[3], "[REDACTED]", text, "secrets")
        text = self._sub_count(_TOKEN_PATTERNS[4], "[REDACTED_JWT]", text, "auth_tokens")
        text = self._sub_count(_OTP_PHRASE_RE, lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(4)}", text, "secrets")
        text = self._sub_count(_TOKEN_PATTERNS[5], lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text, "secrets")
        text = self._sub_count(_EMAIL_RE, "[REDACTED_EMAIL]", text, "emails")
        text = self._sub_count(_WIN_USER_PATH_RE, "[REDACTED_USERPATH]", text, "user_paths")
        text = self._sub_count(_WIN_FWD_USER_PATH_RE, "[REDACTED_USERPATH]", text, "user_paths")
        text = self._sub_count(_POSIX_USER_PATH_RE, "[REDACTED_USERPATH]", text, "user_paths")
        text = self._sub_count(_UNC_PATH_RE, "[REDACTED_USERPATH]", text, "user_paths")

        def _card_repl(m: re.Match[str]) -> str:
            if luhn_valid(m.group(0)):
                self._bump("payment_cards")
                return "[REDACTED_CARD]"
            return m.group(0)

        text = _CREDIT_CARD_RE.sub(_card_repl, text)

        def _ipv4_repl(m: re.Match[str]) -> str:
            masked = _mask_ipv4(m)
            if masked != m.group(0):
                self._bump("ips")
            return masked

        def _ipv6_repl(m: re.Match[str]) -> str:
            masked = _mask_ipv6(m)
            if masked != m.group(0):
                self._bump("ips")
            return masked

        def _phone_repl(m: re.Match[str]) -> str:
            masked = _mask_phone(m)
            if masked != m.group(0):
                self._bump("phones")
            return masked

        def _entropy_repl(m: re.Match[str]) -> str:
            if _is_high_entropy_secret(m.group(0)):
                self._bump("secrets")
                return "[REDACTED_SECRET]"
            return m.group(0)

        text = _IPV4_RE.sub(_ipv4_repl, text)
        text = _IPV6_CANDIDATE_RE.sub(_ipv6_repl, text)
        text = self._sub_count(_MAC_RE, "[REDACTED_MAC]", text, "macs")
        text = self._sub_count(_VN_PHONE_RE, "[REDACTED_PHONE]", text, "phones")
        text = _PHONE_RE.sub(_phone_repl, text)
        text = self._sub_count(_KEYWORD_SECRET_RE, "[REDACTED_SECRET]", text, "secrets")
        text = _HIGH_ENTROPY_RE.sub(_entropy_repl, text)
        if len(text) > limit:
            text = text[: max(1, limit - 14)] + "…[truncated]"
        return text

    def scrub_text(self, value: Any, *, max_len: int | None = None) -> str:
        text = "" if value is None else str(value)
        limit = self.max_text_length if max_len is None else max(1, int(max_len))
        if not self.enabled:
            return text[:limit]
        if self.strict:
            if text:
                self._bump("strict_digests")
                return _masked_text(text)
            return ""
        return self._scrub_text_basic(text, max_len=limit)

    def _scrub_url_basic(self, raw_url: str) -> str:
        url = str(raw_url or "").strip()
        if not url:
            return ""
        if not self.enabled:
            return url
        try:
            parts = urlsplit(url)
            netloc = parts.hostname or ""
            if parts.port and parts.port not in (80, 443):
                netloc = f"{netloc}:{parts.port}"
            query_pairs = parse_qsl(parts.query, keep_blank_values=True)
            sanitized: list[tuple[str, str]] = []
            for key, value in query_pairs:
                if key.casefold() in _SENSITIVE_QUERY_KEYS or SENSITIVE_KEY_RE.search(key):
                    if value:
                        self._bump("query_params")
                    sanitized.append((key, _masked_digest(value) if value else ""))
                else:
                    sanitized.append((key, self._scrub_text_basic(value, max_len=300)))
            path = self._scrub_text_basic(parts.path, max_len=400)
            return urlunsplit((parts.scheme, netloc, path, urlencode(sanitized), ""))
        except Exception:
            return self._scrub_text_basic(url)

    def scrub_url(self, raw_url: str) -> str:
        url = str(raw_url or "").strip()
        if not url:
            return ""
        if not self.enabled:
            return url
        if self.strict:
            try:
                parts = urlsplit(url)
                if not parts.scheme or not parts.hostname:
                    self._bump("strict_digests")
                    return _masked_text(url)
                netloc = parts.hostname
                if parts.port and parts.port not in (80, 443):
                    netloc = f"{netloc}:{parts.port}"
                tail = f"{parts.path}?{parts.query}" if parts.query else parts.path
                self._bump("strict_digests")
                return f"{parts.scheme}://{netloc}/[REDACTED_URL:sha256:{sha256_text(tail)[:16]}]"
            except Exception:
                self._bump("strict_digests")
                return _masked_text(url)
        return self._scrub_url_basic(url)

    # ------------------------------------------------------------------ domain helpers
    def scrub_storage_items(self, items: dict[str, Any]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for key, value in sorted((items or {}).items(), key=lambda kv: str(kv[0])):
            key_text = self._scrub_text_basic(key, max_len=120)
            text = "" if value is None else str(value)
            if self.enabled and (self.strict or SENSITIVE_KEY_RE.search(str(key))):
                if text:
                    self._bump("storage_items")
                cleaned[key_text] = _masked_digest(text) if text else ""
            else:
                cleaned[key_text] = self._scrub_text_basic(text, max_len=500)
        return cleaned

    def scrub_cookie(self, cookie: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key in (
            "name",
            "domain",
            "path",
            "secure",
            "httpOnly",
            "session",
            "sameSite",
            "priority",
            "sourceScheme",
            "sourcePort",
            "expires",
        ):
            if key in cookie:
                val = cookie[key]
                if isinstance(val, str):
                    out[key] = self._scrub_text_basic(val, max_len=200)
                else:
                    out[key] = val
        raw_value = cookie.get("value", "")
        text = "" if raw_value is None else str(raw_value)
        if self.enabled and text:
            self._bump("cookies")
            out["value"] = _masked_digest(text)
        elif not self.enabled:
            out["value"] = text[:500]
        else:
            out["value"] = ""
        out["value_redacted"] = bool(self.enabled and bool(text))
        return out

    def scrub_attributes(self, tag: str, attributes: dict[str, str]) -> dict[str, str]:
        tag_low = str(tag).casefold()
        input_type = ""
        input_sensitive = False
        out: dict[str, str] = {}
        for key, value in sorted((attributes or {}).items(), key=lambda kv: str(kv[0]).casefold()):
            key_low = str(key).casefold()
            if key_low == "type" and tag_low == "input":
                input_type = str(value).casefold()
            if self.enabled and tag_low == "input" and key_low == "name" and SENSITIVE_KEY_RE.search(str(value)):
                input_sensitive = True
            if self.enabled and SENSITIVE_KEY_RE.search(key_low):
                if value:
                    self._bump("attributes")
                out[str(key)] = "[REDACTED]" if value else ""
            elif key_low == "value" and tag_low == "input":
                if input_type == "password":
                    self._bump("attributes")
                    out[str(key)] = "[REDACTED_PASSWORD_FIELD]"
                elif input_sensitive:
                    self._bump("attributes")
                    out[str(key)] = "[REDACTED]"
                else:
                    out[str(key)] = self.scrub_text(value, max_len=300)
            elif self.strict:
                text = "" if value is None else str(value)
                if text:
                    self._bump("strict_digests")
                out[str(key)] = _masked_text(text) if text else ""
            elif key_low in ("style", "class") and not str(value).strip():
                out[str(key)] = ""
            else:
                out[str(key)] = self.scrub_text(value, max_len=300)
        # Password inputs must not retain a value regardless of attribute order.
        if self.enabled and str(tag).casefold() == "input" and input_type == "password" and "value" in out:
            out["value"] = "[REDACTED_PASSWORD_FIELD]"
        return out

    def info(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "level": self.level,
            "max_text_length": self.max_text_length,
            "counts": self.stats(),
        }
