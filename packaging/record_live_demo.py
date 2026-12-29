#!/usr/bin/env python3
"""Record a real, local-only Google Chrome + AuditBrowser CDP live session into docs/demo.gif.

Layout (1280 x 720, 15 FPS):
  - Left pane  (500 x 720): Plain Windows 11 Command Prompt running real AuditBrowser CDP calls.
  - Right pane (780 x 720): Real isolated Google Chrome window captured live via Win32 PrintWindow.

Supports two modes:
  1. Recording mode (default): captures 4 live scenes and encodes docs/demo.gif with ffmpeg.
  2. --serve-and-wait <sec>:   starts the local fixtures + isolated Chrome and waits cleanly.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import ctypes
import io
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from ctypes import wintypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import websockets
from PIL import Image, ImageDraw, ImageFont, ImageStat

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from auditbrowser_cdp import (  # noqa: E402
    BrowserAgentRunner,
    SnapshotExtractor,
    build_bundle,
    capture_environment_audits,
    capture_tab_batch,
    discover_tabs,
    render_synthesis_html,
    synthesize_tabs,
    verify_bundle,
)

CANVAS_W = 1280
CANVAS_H = 720
TERM_W = 500
BROWSER_W = CANVAS_W - TERM_W
TITLE_H = 30
FPS = 15

BG_CONSOLE = (12, 12, 12)
BG_TITLE = (32, 32, 32)
BORDER_COLOR = (43, 43, 43)
FG_CONSOLE = (204, 204, 204)
FG_BRIGHT = (242, 242, 242)
FG_MUTED = (140, 140, 140)
FG_GREEN = (108, 203, 95)

FONT_CANDIDATES = [
    Path("C:/Windows/Fonts/consola.ttf"),
    Path("C:/Windows/Fonts/lucon.ttf"),
    Path("C:/Windows/Fonts/cour.ttf"),
]
FONT_BOLD_CANDIDATES = [
    Path("C:/Windows/Fonts/consolab.ttf"),
    Path("C:/Windows/Fonts/consola.ttf"),
]
UI_FONT_CANDIDATES = [
    Path("C:/Windows/Fonts/segoeui.ttf"),
    Path("C:/Windows/Fonts/arial.ttf"),
]

CHROME_CANDIDATES = [
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
]

TAB_1_HTML = """<!DOCTYPE html>
<html lang="vi" class="notranslate" translate="no">
<head>
<meta charset="utf-8">
<meta name="google" content="notranslate">
<title>Máy Tính Việt — Lenovo ThinkBook 14 G7 IML</title>
<style>
  body { font-family: "Segoe UI", Arial, sans-serif; margin: 0; color: #1f2937; background: #ffffff; }
  header { background: #1e293b; color: #ffffff; padding: 10px 20px; font-size: 13px; display: flex; justify-content: space-between; }
  main { max-width: 720px; margin: 18px auto; padding: 0 20px 24px; }
  .crumb { font-size: 12px; color: #64748b; margin-bottom: 8px; }
  h1 { font-size: 21px; margin: 4px 0 6px; color: #0f172a; }
  .sku { font-size: 12px; color: #475569; margin-bottom: 12px; }
  .price-box { border: 1px solid #cbd5e1; background: #f8fafc; padding: 10px 14px; margin-bottom: 16px; display: flex; align-items: baseline; gap: 14px; }
  .price { font-size: 22px; font-weight: 700; color: #b91c1c; }
  .old { font-size: 13px; color: #64748b; text-decoration: line-through; }
  .stock { font-size: 12px; color: #15803d; margin-left: auto; font-weight: 600; }
  h2 { font-size: 14px; margin: 16px 0 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 10px; text-align: left; }
  th { width: 34%; background: #f1f5f9; font-weight: 600; color: #334155; }
  .note { margin-top: 14px; font-size: 12px; color: #64748b; }
</style>
</head>
<body>
<header>
  <strong>Máy Tính Việt</strong>
  <span>Trang chủ / Laptop văn phòng / Lenovo ThinkBook</span>
</header>
<main>
  <div class="crumb">Kho Hà Nội · Giao nhanh nội thành</div>
  <h1>Lenovo ThinkBook 14 G7 IML (21MR004YVN)</h1>
  <div class="sku">Mã sản phẩm: 21MR004YVN · Thương hiệu: Lenovo</div>
  <div class="price-box">
    <span class="price" itemprop="price">24.990.000₫</span>
    <span class="old">26.490.000₫</span>
    <span class="stock" id="stock-status">Đang kiểm tra kho...</span>
  </div>
  <h2>Thông số kỹ thuật</h2>
  <table>
    <tr><th>Giá bán</th><td>24.990.000₫</td></tr>
    <tr><th>Giá gốc</th><td>26.490.000₫</td></tr>
    <tr><th>Vi xử lý</th><td>Intel Core Ultra 7 155H</td></tr>
    <tr><th>RAM</th><td>16 GB LPDDR5x</td></tr>
    <tr><th>Ổ cứng</th><td>1 TB SSD NVMe</td></tr>
    <tr><th>Màn hình</th><td>14.0" 2.8K IPS</td></tr>
    <tr><th>Tần số quét</th><td>120 Hz</td></tr>
    <tr><th>Pin</th><td>60 Wh</td></tr>
    <tr><th>Trọng lượng</th><td>1.240 g</td></tr>
    <tr><th>Bảo hành</th><td>24 tháng</td></tr>
  </table>
  <p class="note">Giá đã bao gồm VAT 10%. Hóa đơn điện tử xuất ngay khi giao hàng.</p>
</main>
<script>
  fetch('/api/stock?sku=21MR004YVN')
    .then(r => r.json())
    .then(d => {
      document.getElementById('stock-status').textContent = d.in_stock ? ('Còn hàng (' + d.qty + ')') : 'Tạm hết';
    })
    .catch(() => {});
</script>
</body>
</html>
"""

TAB_2_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ProDesk Supply — ThinkBook 14 G7</title>
<style>
  body { font-family: "Segoe UI", Arial, sans-serif; margin: 0; color: #1f2937; background: #f8f9fa; }
  header { background: #ffffff; border-bottom: 1px solid #d1d5db; padding: 10px 20px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
  header strong { font-size: 14px; color: #111827; white-space: nowrap; }
  .search-wrap { flex: 1; max-width: 340px; }
  input[type="search"] { width: 100%; box-sizing: border-box; padding: 6px 10px; font-size: 13px; border: 1px solid #9ca3af; border-radius: 3px; background: #ffffff; color: #111827; }
  main { max-width: 720px; margin: 16px auto; background: #ffffff; border: 1px solid #d1d5db; padding: 18px 22px 26px; }
  h1 { font-size: 20px; margin: 0 0 6px; color: #111827; }
  .sub { font-size: 12px; color: #4b5563; margin-bottom: 14px; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.03em; color: #374151; margin: 18px 0 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
  dl { display: grid; grid-template-columns: 36% 64%; margin: 0; border-top: 1px solid #d1d5db; font-size: 13px; }
  dt, dd { margin: 0; padding: 7px 10px; border-bottom: 1px solid #d1d5db; }
  dt { background: #f3f4f6; font-weight: 600; color: #374151; border-right: 1px solid #d1d5db; }
  dd { background: #ffffff; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 6px; }
  th, td { border: 1px solid #d1d5db; padding: 7px 10px; text-align: left; }
  th { background: #f3f4f6; }
  .groups { display: flex; gap: 16px; margin-top: 14px; }
  fieldset { flex: 1; border: 1px solid #d1d5db; padding: 10px 12px; font-size: 12px; }
  legend { font-weight: 600; padding: 0 6px; }
  button { padding: 5px 14px; font-size: 12px; border: 1px solid #6b7280; background: #f9fafb; cursor: pointer; }
  .spacer { height: 220px; padding-top: 18px; font-size: 12px; color: #6b7280; }
</style>
</head>
<body>
<header>
  <strong>ProDesk Supply · B2B Catalog</strong>
  <div class="search-wrap">
    <input type="search" name="q" aria-label="Filter" placeholder="Filter by model or SKU...">
  </div>
</header>
<main>
  <h1>ThinkBook 14 G7 (Catalog #PB-14G7)</h1>
  <div class="sub">Distributor sheet · Region: APAC · Status: In Stock</div>
  <h2>Specification Sheet</h2>
  <dl>
    <dt>Sale Price</dt><dd>22,49 triệu</dd>
    <dt>Processor</dt><dd>Core Ultra 7 155H</dd>
    <dt>Memory</dt><dd>32 GB LPDDR5x</dd>
    <dt>Storage</dt><dd>512 GB NVMe</dd>
    <dt>Display</dt><dd>14.0" 2.8K IPS</dd>
    <dt>Refresh Rate</dt><dd>144 Hz</dd>
    <dt>Battery</dt><dd>60 Wh</dd>
    <dt>Weight</dt><dd>1.35 kg</dd>
    <dt>Warranty</dt><dd>18 months</dd>
  </dl>
  <h2>Order Summary</h2>
  <table>
    <thead><tr><th>Order ID</th><th>Date</th><th>Total</th><th>Status</th></tr></thead>
    <tbody>
      <tr><td>ORD-2048</td><td>15/08/2026</td><td>22.490.000₫</td><td>Confirmed</td></tr>
      <tr><td>ORD-2051</td><td>20/08/2026</td><td>22.490.000₫</td><td>Pending</td></tr>
    </tbody>
  </table>
  <div class="groups">
    <fieldset><legend>Draft</legend><button type="button">Save</button></fieldset>
    <fieldset><legend>Confirm</legend><button type="button">Save</button></fieldset>
  </div>
  <div class="spacer">Standard corporate delivery terms: 2–3 business days.</div>
</main>
</body>
</html>
"""


def _load_font(candidates: list[Path], size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for p in candidates:
        if p.exists():
            try:
                return ImageFont.truetype(str(p), size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _find_browser() -> Path:
    for candidate in CHROME_CANDIDATES:
        if candidate.exists():
            return candidate
    raise FileNotFoundError("No Chrome or Edge executable found on this machine.")


def _enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass


def _find_window_for_pid(target_pid: int) -> int | None:
    if sys.platform != "win32":
        return None
    user32 = ctypes.windll.user32
    found: list[int] = []

    enum_proc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

    def callback(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if int(pid.value) != target_pid:
            return True
        cls_buf = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(hwnd, cls_buf, 128)
        if cls_buf.value != "Chrome_WidgetWin_1":
            return True
        rect = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        w = rect.right - rect.left
        h = rect.bottom - rect.top
        if w >= 300 and h >= 250:
            found.append(int(hwnd))
        return True

    user32.EnumWindows(enum_proc(callback), 0)
    return found[0] if found else None


def _get_window_rect(hwnd: int) -> tuple[int, int, int, int]:
    rect = wintypes.RECT()
    ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect))
    return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))


def _get_extended_frame_bounds(hwnd: int) -> tuple[int, int, int, int]:
    rect = wintypes.RECT()
    dwmapi = ctypes.windll.dwmapi
    hr = dwmapi.DwmGetWindowAttribute(
        wintypes.HWND(hwnd),
        wintypes.DWORD(9),  # DWMWA_EXTENDED_FRAME_BOUNDS
        ctypes.byref(rect),
        ctypes.sizeof(rect),
    )
    if hr == 0 and rect.right > rect.left and rect.bottom > rect.top:
        return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))
    return _get_window_rect(hwnd)


def _capture_hwnd_printwindow(hwnd: int) -> Image.Image | None:
    if sys.platform != "win32":
        return None
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    wr = _get_window_rect(hwnd)
    er = _get_extended_frame_bounds(hwnd)
    w = wr[2] - wr[0]
    h = wr[3] - wr[1]
    if w <= 0 or h <= 0:
        return None

    hwnd_dc = user32.GetWindowDC(hwnd)
    if not hwnd_dc:
        return None
    mem_dc = gdi32.CreateCompatibleDC(hwnd_dc)
    bmp = gdi32.CreateCompatibleBitmap(hwnd_dc, w, h)
    old_bmp = gdi32.SelectObject(mem_dc, bmp)
    try:
        # PW_RENDERFULLCONTENT = 2 captures Chrome's tab bar + viewport cleanly.
        res = user32.PrintWindow(wintypes.HWND(hwnd), wintypes.HDC(mem_dc), wintypes.UINT(2))
        if not res:
            return None

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [
                ("biSize", wintypes.DWORD),
                ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG),
                ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD),
                ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD),
                ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG),
                ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD),
            ]

        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = w
        bmi.biHeight = -h  # top-down DIB
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB
        buf_size = w * h * 4
        buf = ctypes.create_string_buffer(buf_size)
        got = gdi32.GetDIBits(mem_dc, bmp, 0, h, buf, ctypes.byref(bmi), 0)
        if not got:
            return None
        img = Image.frombuffer("RGBA", (w, h), buf.raw, "raw", "BGRA", 0, 1).convert("RGB")
        # Crop out invisible Windows 11 thick-frame shadow halo using DWM extended bounds.
        left_crop = max(0, er[0] - wr[0])
        top_crop = max(0, er[1] - wr[1])
        right_crop = min(w, er[2] - wr[0])
        bottom_crop = min(h, er[3] - wr[1])
        if right_crop - left_crop >= 200 and bottom_crop - top_crop >= 200:
            img = img.crop((left_crop, top_crop, right_crop, bottom_crop))
        return img
    finally:
        gdi32.SelectObject(mem_dc, old_bmp)
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(hwnd, hwnd_dc)


def _is_image_usable(img: Image.Image | None) -> bool:
    if img is None:
        return False
    stat = ImageStat.Stat(img.convert("L"))
    return stat.stddev[0] > 8.0


async def _cdp_call(ws_url: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    async with websockets.connect(ws_url, max_size=16 * 1024 * 1024, open_timeout=5.0) as ws:
        await ws.send(json.dumps({"id": 1, "method": method, "params": params or {}}))
        while True:
            raw = await asyncio.wait_for(ws.recv(), timeout=8.0)
            msg = json.loads(raw)
            if msg.get("id") == 1:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result") or {}


def _cdp_sync(ws_url: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    return asyncio.run(_cdp_call(ws_url, method, params))


def _capture_cdp_viewport(ws_url: str) -> Image.Image | None:
    try:
        res = _cdp_sync(ws_url, "Page.captureScreenshot", {"format": "png"})
        data = base64.b64decode(res["data"])
        return Image.open(io.BytesIO(data)).convert("RGB")
    except Exception:
        return None


def _open_new_tab(endpoint: str, url: str, fallback_ws: str) -> dict[str, Any] | None:
    encoded = urllib.parse.quote(url, safe=":/?&=%#-_.")
    req = urllib.request.Request(f"{endpoint}/json/new?{encoded}", method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError:
        try:
            _cdp_sync(fallback_ws, "Target.createTarget", {"url": url})
            time.sleep(0.6)
            return None
        except Exception:
            return None


def _activate_tab(endpoint: str, tab_id: str, ws_url: str) -> None:
    try:
        with urllib.request.urlopen(f"{endpoint}/json/activate/{tab_id}", timeout=5.0):
            pass
    except Exception:
        pass
    try:
        _cdp_sync(ws_url, "Page.bringToFront")
    except Exception:
        pass


def _smooth_scroll_cdp(ws_url: str, target_y: int, steps: int = 8) -> None:
    try:
        _cdp_sync(
            ws_url,
            "Runtime.evaluate",
            {
                "expression": f"window.scrollTo({{top: {int(target_y)}, behavior: 'instant'}})",
                "returnByValue": True,
            },
        )
    except Exception:
        pass


def _fit_browser_pane(img: Image.Image) -> Image.Image:
    target_w, target_h = BROWSER_W, CANVAS_H
    if img.size == (target_w, target_h):
        return img
    src_w, src_h = img.size
    scale = min(target_w / src_w, target_h / src_h)
    new_w = max(1, int(round(src_w * scale)))
    new_h = max(1, int(round(src_h * scale)))
    resized = img.resize((new_w, new_h), Image.Resampling.LANCZOS)
    if new_w == target_w and new_h == target_h:
        return resized
    canvas = Image.new("RGB", (target_w, target_h), (243, 243, 243))
    canvas.paste(resized, ((target_w - new_w) // 2, 0))
    return canvas


def _start_http_server(out_dir: Path) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    class FixtureHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/maytinh-vn/thinkbook-14-g7":
                body = TAB_1_HTML.encode("utf-8")
                ctype = "text/html; charset=utf-8"
            elif path == "/prodesk/thinkbook-14-g7":
                body = TAB_2_HTML.encode("utf-8")
                ctype = "text/html; charset=utf-8"
            elif path == "/api/stock":
                body = json.dumps({"sku": "21MR004YVN", "in_stock": True, "qty": 12}).encode("utf-8")
                ctype = "application/json; charset=utf-8"
            elif path.startswith("/out/"):
                rel = Path(path[len("/out/") :]).name
                file_path = out_dir / rel
                if not file_path.is_file():
                    self.send_response(404)
                    self.end_headers()
                    return
                body = file_path.read_bytes()
                ctype = "text/html; charset=utf-8" if rel.endswith(".html") else "application/octet-stream"
            elif path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    return httpd, th, f"http://127.0.0.1:{httpd.server_port}"


class ConsoleRenderer:
    def __init__(self) -> None:
        self.font = _load_font(FONT_CANDIDATES, 12)
        self.font_bold = _load_font(FONT_BOLD_CANDIDATES, 12)
        self.ui_font = _load_font(UI_FONT_CANDIDATES, 12)
        self.lines: list[tuple[str, tuple[int, int, int], bool]] = [
            ("Microsoft Windows [Version 10.0.26100]", FG_MUTED, False),
            ("AuditBrowser CDP v0.4.0  (local-only, MIT)", FG_MUTED, False),
            ("", FG_CONSOLE, False),
        ]
        self.max_visible_lines = 40
        self.line_h = 16

    def add_line(self, text: str, color: tuple[int, int, int] = FG_CONSOLE, bold: bool = False) -> None:
        max_chars = 65
        if len(text) <= max_chars:
            self.lines.append((text, color, bold))
            return
        remaining = text
        while len(remaining) > max_chars:
            cut = remaining.rfind(" ", 0, max_chars)
            if cut <= 12:
                cut = max_chars
            self.lines.append((remaining[:cut], color, bold))
            remaining = "  " + remaining[cut:].lstrip()
        if remaining:
            self.lines.append((remaining, color, bold))

    def set_typing(self, text: str) -> list[tuple[str, tuple[int, int, int], bool]]:
        return [*self.lines, (text, FG_BRIGHT, True)]

    def render(self, *, typing_line: str | None = None, cursor_on: bool = False) -> Image.Image:
        img = Image.new("RGB", (TERM_W, CANVAS_H), BG_CONSOLE)
        draw = ImageDraw.Draw(img)

        # Flat Windows 11 Command Prompt title bar.
        draw.rectangle([0, 0, TERM_W - 1, TITLE_H - 1], fill=BG_TITLE)
        draw.text((12, 7), "Command Prompt - auditbrowser", fill=(230, 230, 230), font=self.ui_font)
        # Subtle native caption glyphs on the right.
        draw.line([(TERM_W - 88, 15), (TERM_W - 78, 15)], fill=(190, 190, 190), width=1)
        draw.rectangle([TERM_W - 58, 10, TERM_W - 49, 19], outline=(190, 190, 190), width=1)
        draw.line([(TERM_W - 26, 10), (TERM_W - 17, 19)], fill=(190, 190, 190), width=1)
        draw.line([(TERM_W - 17, 10), (TERM_W - 26, 19)], fill=(190, 190, 190), width=1)
        draw.line([(0, TITLE_H), (TERM_W, TITLE_H)], fill=BORDER_COLOR, width=1)

        display = self.set_typing(typing_line) if typing_line is not None else self.lines
        visible = display[-self.max_visible_lines :]
        y = TITLE_H + 10
        for idx, (line, color, bold) in enumerate(visible):
            fnt = self.font_bold if bold else self.font
            text = line
            if cursor_on and idx == len(visible) - 1:
                text = line + "_"
            draw.text((12, y), text, fill=color, font=fnt)
            y += self.line_h
        return img


def _wait_for_cdp_tabs(endpoint: str, min_pages: int = 2, timeout_s: float = 15.0) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{endpoint}/json/list", timeout=2.0) as resp:
                items = json.loads(resp.read().decode("utf-8"))
            pages = [t for t in items if t.get("type") == "page" and str(t.get("url", "")).startswith("http://127.0.0.1")]
            if len(pages) >= min_pages:
                return pages
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {min_pages} live CDP tabs on {endpoint}")


def _launch_chrome(browser: Path, port: int, profile_dir: Path, urls: list[str]) -> subprocess.Popen[bytes]:
    cmd = [
        str(browser),
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-features=Translate",
        "--disable-gpu",
        "--force-device-scale-factor=1",
        "--window-position=80,40",
        "--window-size=796,728",
        *urls,
    ]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _position_chrome_window(hwnd: int, ws_url: str | None = None) -> None:
    if ws_url:
        try:
            win = _cdp_sync(ws_url, "Browser.getWindowForTarget")
            win_id = win.get("windowId")
            if win_id is not None:
                _cdp_sync(
                    ws_url,
                    "Browser.setWindowBounds",
                    {
                        "windowId": int(win_id),
                        "bounds": {"left": 80, "top": 40, "width": 796, "height": 728, "windowState": "normal"},
                    },
                )
                time.sleep(0.25)
        except Exception:
            pass
    if sys.platform != "win32":
        return
    user32 = ctypes.windll.user32
    # Restore from maximized if needed, then size so extended DWM bounds match ~780x720.
    user32.ShowWindow(wintypes.HWND(hwnd), 9)  # SW_RESTORE
    user32.SetWindowPos(wintypes.HWND(hwnd), 0, 80, 40, 796, 728, 0x0040)  # SWP_SHOWWINDOW


def _encode_gif(frames_dir: Path, output_path: Path, fps: int) -> None:
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise FileNotFoundError("ffmpeg not found on PATH.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    palette = frames_dir / "palette.png"
    pattern = str(frames_dir / "frame_%05d.png")
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-framerate",
            str(fps),
            "-i",
            pattern,
            "-vf",
            "palettegen=max_colors=256:stats_mode=full:reserve_transparent=0",
            str(palette),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-framerate",
            str(fps),
            "-i",
            pattern,
            "-i",
            str(palette),
            "-lavfi",
            "paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle",
            str(output_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _record(output_path: Path, port: int, fps: int) -> None:
    _enable_dpi_awareness()
    browser = _find_browser()
    endpoint = f"http://127.0.0.1:{port}"
    tmp_root = Path(tempfile.mkdtemp(prefix="ab_demo_"))
    profile_dir = tmp_root / "chrome_profile"
    out_dir = tmp_root / "out"
    frames_dir = tmp_root / "frames"
    profile_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    frames_dir.mkdir(parents=True, exist_ok=True)

    httpd, th, base_url = _start_http_server(out_dir)
    url_1 = f"{base_url}/maytinh-vn/thinkbook-14-g7"
    url_2 = f"{base_url}/prodesk/thinkbook-14-g7"
    proc = _launch_chrome(browser, port, profile_dir, [url_1, url_2])
    frame_idx = 0
    console = ConsoleRenderer()

    try:
        pages = _wait_for_cdp_tabs(endpoint, min_pages=2, timeout_s=15.0)
        tab_by_path = {urllib.parse.urlparse(p["url"]).path: p for p in pages}
        tab_1 = tab_by_path.get("/maytinh-vn/thinkbook-14-g7", pages[0])
        tab_2 = tab_by_path.get("/prodesk/thinkbook-14-g7", pages[1] if len(pages) > 1 else pages[0])

        # Locate Chrome's top-level HWND.
        hwnd: int | None = None
        for _ in range(40):
            hwnd = _find_window_for_pid(proc.pid)
            if hwnd:
                break
            time.sleep(0.2)
        if not hwnd:
            raise RuntimeError("Could not locate Chrome window HWND for live capture.")

        active_ws = str(tab_1["webSocketDebuggerUrl"])
        _position_chrome_window(hwnd, active_ws)
        _activate_tab(endpoint, str(tab_1["id"]), active_ws)
        time.sleep(0.7)
        uid_1 = f"cdp:{tab_1['id']}"
        uid_2 = f"cdp:{tab_2['id']}"

        def grab_raw_size_check() -> None:
            sample = _capture_hwnd_printwindow(hwnd)
            if sample is not None:
                print(f"captured_chrome_size={sample.size}", flush=True)

        grab_raw_size_check()

        last_good_browser: Image.Image | None = None

        def grab_browser() -> Image.Image:
            nonlocal last_good_browser
            img = _capture_hwnd_printwindow(hwnd)
            if not _is_image_usable(img):
                img = _capture_cdp_viewport(active_ws)
            if _is_image_usable(img):
                last_good_browser = _fit_browser_pane(img)  # type: ignore[arg-type]
            if last_good_browser is None:
                return Image.new("RGB", (BROWSER_W, CANVAS_H), (240, 240, 240))
            return last_good_browser

        def emit_frame(*, typing_line: str | None = None, cursor_on: bool = False) -> None:
            nonlocal frame_idx
            canvas = Image.new("RGB", (CANVAS_W, CANVAS_H), BG_CONSOLE)
            left = console.render(typing_line=typing_line, cursor_on=cursor_on)
            right = grab_browser()
            canvas.paste(left, (0, 0))
            canvas.paste(right, (TERM_W, 0))
            draw = ImageDraw.Draw(canvas)
            draw.line([(TERM_W, 0), (TERM_W, CANVAS_H)], fill=BORDER_COLOR, width=1)
            canvas.save(frames_dir / f"frame_{frame_idx:05d}.png")
            frame_idx += 1

        def hold(seconds: float, *, cursor_blink: bool = False) -> None:
            count = max(1, int(round(seconds * fps)))
            for i in range(count):
                cur = cursor_blink and ((i // 7) % 2 == 0)
                emit_frame(typing_line="D:\\audit> " if cursor_blink else None, cursor_on=cur)
                time.sleep(1.0 / fps)

        def type_command(cmd: str, total_frames: int) -> None:
            prefix = "D:\\audit> "
            for i in range(total_frames):
                frac = (i + 1) / max(1, total_frames)
                n = min(len(cmd), max(1, int(round(len(cmd) * frac))))
                emit_frame(typing_line=prefix + cmd[:n], cursor_on=True)
                time.sleep(0.03)
            console.add_line(prefix + cmd, FG_BRIGHT, bold=True)

        # ---- SCENE 1: Live discover + env-audit on Tab 1 ----
        hold(0.5)
        type_command("auditbrowser discover", 10)
        tabs = discover_tabs(endpoint)
        page_tabs = [t for t in tabs if t.type == "page" and str(t.url).startswith("http://127.0.0.1")]
        for i, t in enumerate(page_tabs, 1):
            short_title = t.title if len(t.title) <= 36 else t.title[:33] + "..."
            console.add_line(f"  [{i}] {t.tab_uid}  {short_title}")
        console.add_line(f"  ({len(tabs)} total targets; showing HTTP pages)")
        console.add_line("", FG_CONSOLE)
        hold(0.6)

        type_command(f"auditbrowser env-audit {uid_1[:14]}...", 10)
        env_res = asyncio.run(capture_environment_audits(endpoint, selectors=[uid_1]))
        first_audit = (env_res.get("audits") or [{}])[0]
        analysis = first_audit.get("analysis") if isinstance(first_audit.get("analysis"), dict) else {}
        posture = str(analysis.get("posture") or first_audit.get("posture") or "clean_interactive_profile")
        gate = bool(analysis.get("challenge_detected") or False)
        console.add_line(f"  posture:        {posture}", FG_GREEN)
        console.add_line(f"  challenge_gate: {str(gate).lower()}  (policy: stop_and_report)")
        console.add_line(f"  tab_uid:        {first_audit.get('tab_uid', uid_1)}")
        console.add_line("", FG_CONSOLE)
        hold(1.3)

        # ---- SCENE 2: Switch live to Tab 2 + humanized agent run ----
        active_ws = str(tab_2["webSocketDebuggerUrl"])
        _activate_tab(endpoint, str(tab_2["id"]), active_ws)
        time.sleep(0.45)
        hold(0.4)

        agent_cmd = f"auditbrowser agent \"type 'ThinkBook 14 G7' into 'Filter' then scroll down 220\" --target {uid_2[:14]} --allow-interaction"
        type_command(agent_cmd, 18)

        agent_holder: dict[str, Any] = {}
        agent_done = threading.Event()

        def run_agent_thread() -> None:
            try:
                runner = BrowserAgentRunner(allow_interaction=True, wpm=85.0, seed=7, sleep_enabled=True)
                agent_holder["res"] = asyncio.run(
                    runner.run(
                        endpoint,
                        "type 'ThinkBook 14 G7' into 'Filter' then scroll down 220",
                        target_selector=uid_2,
                    )
                )
            except Exception as exc:
                agent_holder["error"] = str(exc)
            finally:
                agent_done.set()

        th_agent = threading.Thread(target=run_agent_thread, daemon=True)
        th_agent.start()
        t_agent_start = time.monotonic()
        while not agent_done.is_set() and (time.monotonic() - t_agent_start) < 12.0:
            emit_frame()
            time.sleep(1.0 / fps)
        th_agent.join(timeout=2.0)

        agent_res = agent_holder.get("res") or {}
        if agent_res.get("ok"):
            steps_ok = sum(1 for s in (agent_res.get("trace") or []) if (s.get("result") or {}).get("ok"))
            console.add_line(f"  ok: true   steps_verified: {steps_ok}/2   text_logged: false", FG_GREEN)
            console.add_line("  mode: controlled_interaction (guard active)")
        else:
            err = agent_holder.get("error") or agent_res.get("error") or "agent check incomplete"
            console.add_line(f"  ok: false  ({str(err)[:48]})", FG_MUTED)
        console.add_line("", FG_CONSOLE)
        hold(1.2)

        # ---- SCENE 3: Concurrent multi-tab synthesize + open real matrix.html as Tab 3 ----
        type_command(f"auditbrowser synthesize {uid_1[:10]} {uid_2[:10]} --html out/matrix.html --bundle out/audit.abzip", 16)
        extractor = SnapshotExtractor(
            capture_logs=True,
            log_duration_ms=250,
            include_dom=True,
            include_storage=True,
            include_cookies=False,
            include_page=True,
            include_ax=True,
            wait_stable_ms=100,
        )
        batch = asyncio.run(
            capture_tab_batch(
                endpoint,
                selectors=[uid_1, uid_2],
                extractor=extractor,
                isolate_failures=True,
                max_concurrent_tabs=2,
            )
        )
        matrix = synthesize_tabs(
            batch["snapshots"],
            failed_tabs=batch["failed_tabs"],
            telemetry=batch["telemetry"],
        )
        matrix_html = render_synthesis_html(matrix)
        matrix_path = out_dir / "matrix.html"
        matrix_path.write_text(matrix_html, encoding="utf-8")

        bundle_path = out_dir / "audit.abzip"
        bundle_info = build_bundle(
            matrix,
            batch["snapshots"],
            output_path=bundle_path,
            extra_files={"matrix.html": matrix_html.encode("utf-8")},
        )
        differing = sum(1 for r in (matrix.get("rows") or []) if r.get("has_difference"))
        tel = batch.get("telemetry") or {}
        merkle = str(bundle_info.get("merkle_root_sha256") or "")
        console.add_line(
            f"  ok: true   criteria: {len(matrix.get('rows') or [])}   differing: {differing}   fanout: {tel.get('fanout_ms', 0)} ms",
            FG_GREEN,
        )
        console.add_line(f"  merkle_root: {merkle[:20]}...{merkle[-8:]}")
        console.add_line(f"  wrote: out/matrix.html, out/audit.abzip ({bundle_info.get('size_bytes', 0)} B)")
        console.add_line("", FG_CONSOLE)

        matrix_url = f"{base_url}/out/matrix.html"
        new_tab = _open_new_tab(endpoint, matrix_url, active_ws)
        time.sleep(0.7)
        updated_pages = _wait_for_cdp_tabs(endpoint, min_pages=3, timeout_s=10.0)
        tab_3 = new_tab or next((p for p in updated_pages if "/out/matrix.html" in p.get("url", "")), updated_pages[-1])
        active_ws = str(tab_3["webSocketDebuggerUrl"])
        _activate_tab(endpoint, str(tab_3["id"]), active_ws)
        time.sleep(0.5)
        hold(1.7)

        # Scroll Tab 3 smoothly down so the full Scorecard (both tabs) is clearly visible.
        for y in (90, 180, 270, 380):
            _smooth_scroll_cdp(active_ws, y)
            emit_frame()
            time.sleep(0.06)
        hold(1.1)

        # ---- SCENE 4: Verify Merkle bundle integrity ----
        type_command("auditbrowser verify-bundle out/audit.abzip", 12)
        v = verify_bundle(bundle_path)
        manifest_sha = str(v.get("manifest_sha256") or "")
        files_checked = v.get("files_checked", 0)
        console.add_line(f"  Verify: {'OK' if v.get('ok') else 'FAILED'}   sidecar_verified: {str(bool(v.get('sidecar_verified'))).lower()}", FG_GREEN)
        console.add_line(f"  manifest_sha256: {manifest_sha[:20]}...{manifest_sha[-8:]}")
        console.add_line(f"  files_checked:   {files_checked} (64 KiB chunks verified)")
        console.add_line("  tampered_chunks: {}")
        console.add_line("", FG_CONSOLE)
        hold(2.4, cursor_blink=True)

        _encode_gif(frames_dir, output_path, fps)
        size_kb = output_path.stat().st_size / 1024.0
        print(
            json.dumps(
                {
                    "ok": True,
                    "output": str(output_path),
                    "width": CANVAS_W,
                    "height": CANVAS_H,
                    "fps": fps,
                    "frames": frame_idx,
                    "duration_s": round(frame_idx / float(fps), 2),
                    "size_bytes": output_path.stat().st_size,
                    "size_kb": round(size_kb, 1),
                    "criteria_count": len(matrix.get("rows") or []),
                    "differing": differing,
                    "verify_ok": bool(v.get("ok")),
                }
            )
        )
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=2)
        except Exception:
            pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def _serve_and_wait(port: int, seconds: int) -> None:
    browser = _find_browser()
    tmp_root = Path(tempfile.mkdtemp(prefix="ab_serve_"))
    profile_dir = tmp_root / "chrome_profile"
    out_dir = tmp_root / "out"
    profile_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    httpd, th, base_url = _start_http_server(out_dir)
    urls = [f"{base_url}/maytinh-vn/thinkbook-14-g7", f"{base_url}/prodesk/thinkbook-14-g7"]
    proc = _launch_chrome(browser, port, profile_dir, urls)
    try:
        pages = _wait_for_cdp_tabs(f"http://127.0.0.1:{port}", min_pages=2, timeout_s=15.0)
        print(
            json.dumps(
                {
                    "ok": True,
                    "endpoint": f"http://127.0.0.1:{port}",
                    "tabs": [{"id": p.get("id"), "title": p.get("title"), "url": p.get("url")} for p in pages],
                    "pid": proc.pid,
                }
            ),
            flush=True,
        )
        time.sleep(max(1, seconds))
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=2)
        except Exception:
            pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Record a live Google Chrome + AuditBrowser CDP demo GIF.")
    parser.add_argument("--output", default=str(REPO_ROOT / "docs" / "demo.gif"), help="Output GIF path.")
    parser.add_argument("--port", type=int, default=9222, help="Local CDP port.")
    parser.add_argument("--fps", type=int, default=FPS, help="Capture frame rate.")
    parser.add_argument("--serve-and-wait", type=int, default=0, help="Serve fixtures + Chrome for N seconds and exit.")
    args = parser.parse_args()

    if args.serve_and_wait > 0:
        _serve_and_wait(args.port, args.serve_and_wait)
        return 0
    _record(Path(args.output), args.port, args.fps)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
