#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wifi_scan_gui.py — FinalDance (ESP32-C5) 扫描数据流式入库工具 · 图形界面

本工具复用 wifi_scan_db.py 的入库逻辑，在电脑本地启动一个 Web 服务，
并自动打开浏览器呈现控制界面：

  - 启动 / 停止流式采集（SSE 实时接收开发板扫描数据）
  - 实时网络表（自动刷新、按频段/加密/SSID/信号筛选）
  - 统计卡片（累计/当前可见/平均信号/频段与加密分布）
  - 导出 CSV、去重清理
  - 开发板「流式传输开关」远程控制（/api/scanstream/*）

用法:
  python wifi_scan_gui.py                     # 默认端口 8000，自动打开浏览器
  python wifi_scan_gui.py --port 8123 --no-browser
  python wifi_scan_gui.py --db mydb.db --board 192.168.4.1
"""

import argparse
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import wifi_scan_db  # noqa: E402  (复用 connect_db / ingest_snapshot / sse_blocks ...)

STATE_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# 后台采集线程：SSE 流式接收 + 增量入库
# ---------------------------------------------------------------------------
class CollectorThread(threading.Thread):
    def __init__(self, db_path, board_host):
        super().__init__(daemon=True)
        self.db_path = db_path
        self.board_host = board_host
        self.stop_evt = threading.Event()
        self.last_update = None
        self.last_error = None
        self.conn = None

    def stop(self):
        self.stop_evt.set()

    def run(self):
        base = f"http://{self.board_host}"
        stream_url = f"{base}/api/scan/stream"
        export_url = f"{base}/api/scan/export?format=json"
        retry = 2
        try:
            self.conn = wifi_scan_db.connect_db(self.db_path)
        except Exception as e:  # noqa: BLE001
            self.last_error = f"数据库打开失败: {e}"
            return

        while not self.stop_evt.is_set():
            try:
                # 先拉一轮快照（同时校验开发板在线）
                snap = wifi_scan_db.fetch_json(export_url, timeout=10)
                wifi_scan_db.ingest_snapshot(self.conn, snap, verbose=False)
                self.last_update = time.time()
                retry = 2
                # 进入 SSE 持续接收
                for block in wifi_scan_db.sse_blocks(stream_url):
                    if self.stop_evt.is_set():
                        return
                    data = wifi_scan_db.parse_sse_data(block)
                    if not data:
                        continue
                    try:
                        payload = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    if payload.get("status") == "success":
                        wifi_scan_db.ingest_snapshot(self.conn, payload, verbose=False)
                        self.last_update = time.time()
            except urllib.error.HTTPError as e:
                if e.code == 503:
                    self.last_error = "开发板流式传输已关闭（网页端 Enable Streaming 后可恢复）"
                else:
                    self.last_error = f"HTTP {e.code}"
            except Exception as e:  # noqa: BLE001
                self.last_error = str(e)[:120]
            if self.stop_evt.is_set():
                break
            time.sleep(retry)
            retry = min(retry * 2, 30)


# ---------------------------------------------------------------------------
# 数据访问（每次请求独立连接，timeout 避免写锁冲突）
# ---------------------------------------------------------------------------
def open_db(db_path):
    return sqlite3.connect(db_path, timeout=10)


def db_stats(db_path):
    conn = open_db(db_path)
    try:
        total, present = conn.execute(
            "SELECT COUNT(*), SUM(is_present) FROM networks").fetchone()
        total = total or 0
        present = present or 0
        avg = conn.execute(
            "SELECT AVG(rssi) FROM networks WHERE is_present=1").fetchone()[0]
        bands = conn.execute(
            "SELECT band, COUNT(*) FROM networks GROUP BY band ORDER BY 2 DESC").fetchall()
        secs = conn.execute(
            "SELECT security, COUNT(*) FROM networks GROUP BY security ORDER BY 2 DESC").fetchall()
        hist = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        return {
            "total": total, "present": present,
            "avg_rssi": round(avg, 0) if avg else None,
            "bands": bands, "securities": secs, "history": hist,
        }
    finally:
        conn.close()


def db_networks(db_path, band=None, security=None, ssid=None,
                min_rssi=None, present_only=False, limit=200):
    conn = open_db(db_path)
    try:
        sql = ("SELECT bssid, ssid, band, channel, second_channel, rssi, phy_mode, "
               "security, is_hidden, first_seen, last_seen, seen_count, is_present "
               "FROM networks WHERE 1=1")
        params = []
        if band:
            sql += " AND band = ?"
            params.append(band)
        if security:
            sql += " AND security LIKE ?"
            params.append(f"%{security}%")
        if ssid:
            sql += " AND ssid LIKE ?"
            params.append(f"%{ssid}%")
        if min_rssi is not None:
            sql += " AND rssi >= ?"
            params.append(min_rssi)
        if present_only:
            sql += " AND is_present = 1"
        sql += " ORDER BY band, channel, rssi DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        cols = ("bssid", "ssid", "band", "channel", "second_channel", "rssi",
                "phy_mode", "security", "is_hidden", "first_seen", "last_seen",
                "seen_count", "is_present")
        return [dict(zip(cols, r)) for r in rows]
    finally:
        conn.close()


def db_dedup(db_path, stale_days=None, purge=False):
    conn = open_db(db_path)
    try:
        dup = conn.execute(
            "SELECT COUNT(*) FROM (SELECT LOWER(bssid) b FROM networks "
            "GROUP BY b HAVING COUNT(DISTINCT bssid) > 1)").fetchone()[0]
        stale = 0
        purged = 0
        if stale_days:
            import datetime
            cutoff = (datetime.datetime.now() -
                      datetime.timedelta(days=stale_days)).isoformat()
            stale = conn.execute(
                "SELECT COUNT(*) FROM networks WHERE is_present=0 AND last_seen < ?",
                (cutoff,)).fetchone()[0]
            if purge and stale:
                conn.execute(
                    "DELETE FROM networks WHERE is_present=0 AND last_seen < ?",
                    (cutoff,))
                conn.commit()
                purged = stale
        total = conn.execute("SELECT COUNT(*) FROM networks").fetchone()[0]
        return {"pseudo_dup": dup, "stale": stale, "purged": purged, "total": total}
    finally:
        conn.close()


def board_scanstream(action, board_host, timeout=6):
    """代理访问开发板的 /api/scanstream/* 。action: status | on | off"""
    if action == "status":
        url = f"http://{board_host}/api/scanstream/status"
    else:
        v = "1" if action == "on" else "0"
        url = f"http://{board_host}/api/scanstream/control?enabled={v}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception as e:  # noqa: BLE001
        return {"enabled": None, "error": str(e)[:80]}


# ---------------------------------------------------------------------------
# 收集器全局状态
# ---------------------------------------------------------------------------
collector = None          # CollectorThread 或 None
collector_db = None
collector_board = None


def ensure_db_path(db_path):
    """相对路径统一换算到脚本目录。"""
    if not os.path.isabs(db_path):
        db_path = os.path.join(SCRIPT_DIR, db_path)
    return db_path


# ---------------------------------------------------------------------------
# HTTP 处理
# ---------------------------------------------------------------------------
class ScanGUIHandler(BaseHTTPRequestHandler):
    server_version = "ScanGUI/1.0"

    def _send(self, code, body, ctype="application/json; charset=utf-8",
              headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def do_GET(self):
        global collector, collector_db, collector_board
        path = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(path.query)
        route = path.path

        if route in ("/", "/index.html"):
            self._send(200, INDEX_HTML, "text/html; charset=utf-8")
            return

        if route == "/api/status":
            st = {
                "collecting": bool(collector and collector.is_alive()),
                "db": collector_db or "",
                "board": collector_board or "",
                "last_update": collector.last_update if collector else None,
                "last_error": collector.last_error if collector else None,
            }
            self._json(st)
            return

        if route == "/api/start":
            board = query.get("board", [collector_board or wifi_scan_db.DEFAULT_HOST])[0]
            dbp = query.get("db", [collector_db or wifi_scan_db.DEFAULT_DB])[0]
            if collector and collector.is_alive():
                self._json({"ok": False, "error": "已在采集中"})
                return
            dbp = ensure_db_path(dbp)
            collector_board = board
            collector_db = dbp
            collector = CollectorThread(dbp, board)
            collector.start()
            self._json({"ok": True, "db": dbp, "board": board})
            return

        if route == "/api/stop":
            if collector:
                collector.stop()
            self._json({"ok": True})
            return

        if route == "/api/networks":
            try:
                rows = db_networks(
                    ensure_db_path(collector_db or wifi_scan_db.DEFAULT_DB),
                    band=query.get("band", [""])[0] or None,
                    security=query.get("security", [""])[0] or None,
                    ssid=query.get("ssid", [""])[0] or None,
                    min_rssi=int(query["min_rssi"][0]) if query.get("min_rssi") else None,
                    present_only=query.get("present", ["0"])[0] == "1",
                    limit=int(query.get("limit", ["200"])[0]),
                )
                self._json({"ok": True, "networks": rows})
            except Exception as e:  # noqa: BLE001
                self._json({"ok": False, "error": str(e)[:120]}, 500)
            return

        if route == "/api/stats":
            try:
                self._json({"ok": True, "stats": db_stats(
                    ensure_db_path(collector_db or wifi_scan_db.DEFAULT_DB))})
            except Exception as e:  # noqa: BLE001
                self._json({"ok": False, "error": str(e)[:120]}, 500)
            return

        if route == "/api/export":
            try:
                conn = open_db(ensure_db_path(collector_db or wifi_scan_db.DEFAULT_DB))
                rows = conn.execute(
                    "SELECT bssid, ssid, band, channel, second_channel, rssi, phy_mode, "
                    "security, is_hidden, first_seen, last_seen, seen_count, is_present "
                    "FROM networks ORDER BY band, channel, rssi DESC").fetchall()
                conn.close()
                cols = ("bssid", "ssid", "band", "channel", "second_channel", "rssi",
                        "phy_mode", "security", "is_hidden", "first_seen", "last_seen",
                        "seen_count", "is_present")

                def esc(v):
                    s = str(v if v is not None else "")
                    return f'"{s.replace(chr(34), chr(34) * 2)}"' \
                        if any(c in s for c in ',"\n') else s

                csv_lines = [",".join(cols)]
                csv_lines += [",".join(esc(v) for v in r) for r in rows]
                body = ("\ufeff" + "\n".join(csv_lines) + "\n").encode("utf-8")
                self._send(200, body, "text/csv; charset=utf-8",
                           {"Content-Disposition": 'attachment; filename="scan_networks.csv"'})
            except Exception as e:  # noqa: BLE001
                self._json({"ok": False, "error": str(e)[:120]}, 500)
            return

        if route == "/api/dedup":
            stale = int(query.get("stale_days", ["0"])[0]) or None
            purge = query.get("purge", ["0"])[0] == "1"
            try:
                self._json({"ok": True, "result": db_dedup(
                    ensure_db_path(collector_db or wifi_scan_db.DEFAULT_DB),
                    stale_days=stale, purge=purge)})
            except Exception as e:  # noqa: BLE001
                self._json({"ok": False, "error": str(e)[:120]}, 500)
            return

        if route == "/api/board/stream":
            board = query.get("board", [collector_board or wifi_scan_db.DEFAULT_HOST])[0]
            action = query.get("action", ["status"])[0]
            self._json(board_scanstream(action, board))
            return

        self._json({"ok": False, "error": "not found"}, 404)

    def log_message(self, fmt, *args):  # 静默访问日志
        pass


# ---------------------------------------------------------------------------
# 界面 HTML（深色 + 绿色主题，与开发板网页风格一致）
# ---------------------------------------------------------------------------
INDEX_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FinalDance · 扫描数据库</title>
<style>
:root{
  --bg:#0d1017; --card:#151a24; --line:#232b3b; --line2:#31405a;
  --accent:#6366f1; --accent2:#8b5cf6;
  --ok:#34d399; --err:#f87171; --warn:#fbbf24;
  --green:#34d399; --amber:#fbbf24;
  --text:#e5eaf2; --muted:#8b98ab;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:
  radial-gradient(1100px 700px at 85% -10%, #1b2340 0%, transparent 60%),
  radial-gradient(900px 600px at -10% 115%, #15203a 0%, transparent 55%),
  var(--bg);
  color:var(--text); min-height:100vh; padding:22px;
  font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,-apple-system,sans-serif}
h1{font-size:22px;font-weight:700;letter-spacing:.5px;margin-bottom:2px;
  background:linear-gradient(90deg,#a5b4fc,#818cf8 45%,#c084fc);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--muted);font-size:12.5px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px;margin-bottom:16px}
.card{background:linear-gradient(180deg,#171c27,#12161f);
  border:1px solid var(--line);border-radius:14px;padding:14px 16px;
  box-shadow:0 4px 18px rgba(0,0,0,.35)}
.card h3{font-size:11.5px;letter-spacing:1.5px;color:var(--muted);
  text-transform:uppercase;margin-bottom:10px}
.card .big{font-size:28px;font-weight:600;color:var(--text)}
.card .kv{font-size:12.5px;color:var(--muted);margin:3px 0}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
label{font-size:12px;color:var(--muted)}
input,select{background:#0d1117;border:1px solid var(--line);color:var(--text);
  font:13px "Segoe UI",system-ui,sans-serif;padding:7px 10px;border-radius:8px;
  transition:border-color .15s}
input:focus,select:focus{border-color:var(--accent);outline:none}
button{font:600 13px "Segoe UI",system-ui,sans-serif;padding:7px 14px;border-radius:8px;
  border:1px solid var(--line);background:#1a2030;color:var(--text);
  cursor:pointer;transition:all .15s}
button:hover{border-color:var(--accent);transform:translateY(-1px)}
button:disabled{opacity:.35;cursor:not-allowed;transform:none}
.btn-go{background:linear-gradient(135deg,var(--accent),var(--accent2));border:none;color:#fff}
.btn-go:hover{filter:brightness(1.12)}
.btn-stop{background:#241018;border-color:#4c2031;color:#fda4af}
.btn-stop:hover{border-color:var(--err)}
.btn-amber{background:#241a0c;border-color:#4c3a1c;color:var(--warn)}
.btn-amber:hover{border-color:var(--warn)}
.status{padding:7px 12px;border-radius:8px;font-size:12px;font-weight:600;letter-spacing:.5px}
.status.ok{background:rgba(52,211,153,.12);color:var(--ok);border:1px solid rgba(52,211,153,.35)}
.status.err{background:rgba(248,113,113,.12);color:var(--err);border:1px solid rgba(248,113,113,.35)}
.status.idle{background:rgba(139,152,171,.1);color:var(--muted);border:1px solid var(--line)}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:12.5px}
th,td{text-align:left;padding:8px 10px;white-space:nowrap}
th{position:sticky;top:0;background:rgba(21,26,36,.92);backdrop-filter:blur(6px);
  color:var(--muted);font-weight:600;border-bottom:1px solid var(--line2);z-index:1}
td{border-bottom:1px solid #1b2230}
tbody tr:hover td{background:rgba(99,102,241,.07)}
.sec{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:600}
.sec.Open{color:#fda4af;background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.35)}
.sec.WPA{color:#a5b4fc;background:rgba(99,102,241,.12);border:1px solid rgba(99,102,241,.35)}
.present{color:var(--ok)} .absent{color:#5b6675}
.ban{width:16px;text-align:center}
footer{margin-top:16px;color:var(--muted);font-size:11.5px}
::-webkit-scrollbar{width:9px;height:9px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:#2b3a52;border-radius:6px}
::-webkit-scrollbar-thumb:hover{background:#3b4f6e}
</style>
</head>
<body>
<h1>FinalDance · 无线扫描数据库</h1>
<div class="sub">ESP32-C5 扫描数据流式入库 · SSE + SQLite 增量更新 · BSSID 去重</div>

<div class="grid">
  <div class="card">
    <h3>采集控制</h3>
    <div id="coll-status" class="status idle">已停止</div>
    <div class="row" style="margin:8px 0">
      <button id="btn-start" class="btn-go">开始采集</button>
      <button id="btn-stop" class="btn-stop">停止采集</button>
    </div>
    <div class="kv">开发板: <input id="inp-board" value="192.168.4.1" size="13"></div>
    <div class="kv">数据库: <input id="inp-db" value="scans.db" size="20"></div>
    <div class="kv" id="kv-last">最近更新: -</div>
    <div class="kv" id="kv-err" style="color:var(--amber)">-</div>
  </div>
  <div class="card">
    <h3>开发板数据流开关</h3>
    <div id="brd-status" class="status idle">查询中...</div>
    <div class="row" style="margin:8px 0">
      <button id="btn-brd-on" class="btn-go">启用</button>
      <button id="btn-brd-off" class="btn-stop">禁用</button>
    </div>
    <div class="kv">远程控制开发板的 /api/scanstream/* 开关。</div>
  </div>
  <div class="card">
    <h3>统计</h3>
    <div class="kv">AP 总数:  <span id="st-total" class="big">-</span></div>
    <div class="kv">在线:    <span id="st-present" style="color:var(--green)">-</span></div>
    <div class="kv">平均信号:   <span id="st-avg">-</span> dBm</div>
    <div class="kv">快照:  <span id="st-hist">-</span></div>
  </div>
  <div class="card">
    <h3>分布</h3>
    <div class="kv">频段:</div>
    <div id="st-bands" class="kv">-</div>
    <div class="kv">加密:</div>
    <div id="st-secs" class="kv">-</div>
  </div>
  <div class="card">
    <h3>维护</h3>
    <div class="row" style="margin:6px 0">
      <button id="btn-export" class="btn-amber">导出 CSV</button>
    </div>
    <div class="row">
      <input id="inp-stale" value="7" size="3" title="失效天数"> 天
      <button id="btn-dedup" class="btn-amber">去重</button>
      <label><input type="checkbox" id="chk-purge"> 清理</label>
    </div>
  </div>
</div>

<div class="row">
  <label>频段</label>
  <select id="f-band"><option value="">全部</option><option value="2.4 GHz">2.4 GHz</option>
    <option value="5 GHz">5 GHz</option></select>
  <label>加密</label>
  <input id="f-sec" placeholder="WPA2 / Open ..." size="14">
  <label>SSID</label>
  <input id="f-ssid" placeholder="包含 ..." size="14">
  <label><input type="checkbox" id="f-present"> 仅在线</label>
  <button id="btn-refresh" class="btn-go">刷新</button>
  <span class="status idle" id="tbl-info">-</span>
</div>

<div style="max-height:58vh;overflow:auto;border:1px solid var(--line2);border-radius:12px">
<table id="tbl">
<thead><tr>
<th></th><th>SSID</th><th>BSSID</th><th>频段</th><th>CH</th><th>RSSI</th>
<th>PHY</th><th>加密</th><th>首次</th><th>最近</th><th>次数</th>
</tr></thead>
<tbody></tbody>
</table>
</div>

<footer>数据源: /api/scan/stream (SSE) · 数据库: SQLite (BSSID 主键去重) · 本页面仅监听本机 127.0.0.1</footer>

<script>
const $ = id => document.getElementById(id);
let autoRefresh = true;

async function jget(url) {
  const r = await fetch(url);
  return r.json();
}

function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, '0');
  return d.getMonth() + 1 + '-' + d.getDate() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

async function refreshStatus() {
  const s = await jget('/api/status');
  const el = $('coll-status');
  if (s.collecting) { el.textContent = '采集中'; el.className = 'status ok'; }
  else { el.textContent = '已停止'; el.className = 'status idle'; }
  $('btn-start').disabled = s.collecting;
  $('btn-stop').disabled = !s.collecting;
  if (s.db) { $('inp-db').value = s.db; }
  if (s.board) { $('inp-board').value = s.board; }
  $('kv-last').textContent = '最近更新: ' + fmtTime(s.last_update);
  $('kv-err').textContent = s.last_error || '-';
}

async function refreshBoard() {
  const b = $('inp-board').value || '192.168.4.1';
  const r = await jget('/api/board/stream?action=status&board=' + b);
  const el = $('brd-status');
  if (r.enabled === true) { el.textContent = '流已启用'; el.className = 'status ok'; }
  else if (r.enabled === false) { el.textContent = '流已禁用'; el.className = 'status err'; }
  else { el.textContent = '开发板不可达'; el.className = 'status idle'; }
}

async function refreshStats() {
  const s = await jget('/api/stats');
  if (!s.ok) return;
  const d = s.stats;
  $('st-total').textContent = d.total;
  $('st-present').textContent = d.present;
  $('st-avg').textContent = d.avg_rssi === null ? '-' : d.avg_rssi;
  $('st-hist').textContent = d.history;
  $('st-bands').textContent = (d.bands || []).map(b => b[0] + ' × ' + b[1]).join(' · ');
  $('st-secs').textContent = (d.securities || []).map(x => (x[0] || '?') + ' × ' + x[1]).join(' · ');
}

async function refreshTable() {
  const b = $('f-band').value, sec = $('f-sec').value.trim(),
        ssid = $('f-ssid').value.trim(), pres = $('f-present').checked ? '1' : '0';
  const r = await jget('/api/networks?band=' + encodeURIComponent(b) +
    '&security=' + encodeURIComponent(sec) + '&ssid=' + encodeURIComponent(ssid) +
    '&present=' + pres + '&limit=300');
  const tb = $('tbl').querySelector('tbody');
  if (!r.ok) { $('tbl-info').textContent = 'ERR'; return; }
  const n = r.networks || [];
  $('tbl-info').textContent = n.length + ' 行';
  tb.innerHTML = '';
  for (const w of n) {
    const tr = document.createElement('tr');
    const cls = w.is_present ? 'present' : 'absent';
    const secClass = /Open/i.test(w.security) ? 'Open' : 'WPA';
    tr.innerHTML =
      '<td class="' + cls + '">' + (w.is_present ? '●' : '○') + '</td>' +
      '<td>' + esc(w.ssid) + (w.is_hidden ? ' <i>(隐藏)</i>' : '') + '</td>' +
      '<td>' + w.bssid + '</td>' +
      '<td>' + (w.band || '') + '</td>' +
      '<td>' + w.channel + '</td>' +
      '<td>' + w.rssi + '</td>' +
      '<td>' + (w.phy_mode || '') + '</td>' +
      '<td><span class="sec ' + secClass + '">' + esc(w.security) + '</span></td>' +
      '<td>' + w.first_seen + '</td>' +
      '<td>' + w.last_seen + '</td>' +
      '<td>' + w.seen_count + '</td>';
    tb.appendChild(tr);
  }
}

function esc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

$('btn-start').onclick = async () => {
  const b = $('inp-board').value.trim() || '192.168.4.1';
  const d = $('inp-db').value.trim() || 'scans.db';
  const r = await jget('/api/start?board=' + encodeURIComponent(b) + '&db=' + encodeURIComponent(d));
  if (!r.ok) alert(r.error || '启动失败');
  refreshStatus();
};
$('btn-stop').onclick = async () => { await jget('/api/stop'); refreshStatus(); };
$('btn-brd-on').onclick = async () => {
  const b = $('inp-board').value.trim() || '192.168.4.1';
  await jget('/api/board/stream?action=on&board=' + b); refreshBoard();
};
$('btn-brd-off').onclick = async () => {
  const b = $('inp-board').value.trim() || '192.168.4.1';
  await jget('/api/board/stream?action=off&board=' + b); refreshBoard();
};
$('btn-export').onclick = () => { window.open('/api/export'); };
$('btn-dedup').onclick = async () => {
  const sd = $('inp-stale').value.trim() || '0';
  const pu = $('chk-purge').checked ? '1' : '0';
  const r = await jget('/api/dedup?stale_days=' + sd + '&purge=' + pu);
  if (r.ok) {
    const x = r.result;
    alert('去重检查完成\\n伪重复组: ' + x.pseudo_dup + '\\n失效记录: ' + x.stale +
          '\\n已清理: ' + x.purged + '\\n库内总数: ' + x.total);
  } else alert(r.error);
  refreshStats(); refreshTable();
};
$('btn-refresh').onclick = refreshTable;
$('f-band').onchange = refreshTable;
$('f-sec').onchange = refreshTable;
$('f-ssid').onchange = refreshTable;
$('f-present').onchange = refreshTable;

setInterval(refreshStatus, 2000);
setInterval(refreshBoard, 5000);
setInterval(refreshStats, 3000);
setInterval(refreshTable, 3000);
refreshStatus(); refreshBoard(); refreshStats(); refreshTable();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="FinalDance 扫描数据库图形界面")
    ap.add_argument("--port", type=int, default=8000, help="GUI 服务端口（默认 8000）")
    ap.add_argument("--host", default="127.0.0.1", help="监听地址（默认仅本机）")
    ap.add_argument("--db", default=wifi_scan_db.DEFAULT_DB, help="数据库文件")
    ap.add_argument("--board", default=wifi_scan_db.DEFAULT_HOST, help="开发板地址")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = ap.parse_args()

    global collector_db, collector_board
    collector_db = ensure_db_path(args.db)
    collector_board = args.board

    # 确保数据库可建表
    conn = wifi_scan_db.connect_db(collector_db)
    conn.close()

    srv = ThreadingHTTPServer((args.host, args.port), ScanGUIHandler)
    url = f"http://{args.host}:{args.port}/"
    print(f"[i] 图形界面已启动: {url}")
    print(f"[i] 数据库: {collector_db}   开发板: http://{args.board}")
    print("[i] 按 Ctrl+C 退出。")

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        global collector
        if collector:
            collector.stop()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
