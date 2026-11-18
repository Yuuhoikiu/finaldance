#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wifi_scan_db.py — yuuhikui (ESP32-C5) 扫描数据流式入库工具

通过 Server-Sent Events (SSE) 从开发板实时接收 WiFi 扫描数据，
增量写入本地 SQLite 数据库（以 BSSID 为主键去重），并提供
查询 / 统计 / 导出 / 去重清理等基本操作。

前置条件：
  1. 电脑连接到开发板热点 "yuuhikui"（密码 h4ck3rm4n）
  2. 能通过浏览器打开 http://192.168.4.1/

用法示例：
  python wifi_scan_db.py collect --db scans.db                  # SSE 流式持续入库
  python wifi_scan_db.py collect --db scans.db --once           # 只拉取一轮快照后退出
  python wifi_scan_db.py collect --db scans.db --poll-only      # 改用轮询 /api/scan/export
  python wifi_scan_db.py query  --db scans.db --band "5 GHz"    # 查询（可按频段/加密/SSID过滤）
  python wifi_scan_db.py stats  --db scans.db                   # 统计概览
  python wifi_scan_db.py export --db scans.db -o scan_networks.csv
  python wifi_scan_db.py dedup  --db scans.db                   # 去重完整性检查
  python wifi_scan_db.py dedup  --db scans.db --stale-days 7 --purge   # 清理7天未见的失效记录
"""

import argparse
import datetime
import json
import os
import sqlite3
import sys
import time
import urllib.request

DEFAULT_HOST = "192.168.4.1"
DEFAULT_DB = "scans.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (
    bssid          TEXT PRIMARY KEY,          -- 唯一键，保证去重
    ssid           TEXT,
    rssi           INTEGER,
    channel        INTEGER,
    second_channel INTEGER,
    band           TEXT,
    phy_mode       TEXT,
    security       TEXT,
    is_hidden      INTEGER,
    first_seen     TEXT,                      -- 首次发现时间
    last_seen      TEXT,                      -- 最近一次出现时间
    seen_count     INTEGER DEFAULT 1,         -- 累计出现次数
    is_present     INTEGER DEFAULT 1          -- 最近一轮快照中是否可见
);
CREATE INDEX IF NOT EXISTS idx_band   ON networks(band);
CREATE INDEX IF NOT EXISTS idx_ssid   ON networks(ssid);
CREATE INDEX IF NOT EXISTS idx_last   ON networks(last_seen);

CREATE TABLE IF NOT EXISTS scan_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at    TEXT,
    network_count INTEGER
);
"""


def now_str():
    return datetime.datetime.now().isoformat(timespec="seconds")


def connect_db(db_path):
    conn = sqlite3.connect(db_path, timeout=15)
    # WAL 允许读写并发，避免后台持续写入时界面查询被长时间阻塞
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def ingest_snapshot(conn, payload, verbose=True):
    """增量入库一轮扫描快照。

    payload: {"status": "success", "networks": [{ssid,bssid,rssi,channel,
              second_channel,band,phy_mode,security,is_hidden}, ...]}

    规则：
      - 以 BSSID（统一小写）为唯一键，新网络 INSERT，已存在的 UPDATE（刷新信号
        并累加 seen_count），实现增量更新 + 去重；
      - 本轮快照未出现的网络标记 is_present=0（可能已离线，保留历史）；
      - 每轮快照写入 scan_history 便于回溯。
    """
    networks = payload.get("networks") or []
    now = now_str()
    added = updated = 0
    present = []

    for net in networks:
        bssid = (net.get("bssid") or "").strip().lower()
        if not bssid:
            continue
        row = (net.get("ssid") or "", int(net.get("rssi", 0) or 0),
               int(net.get("channel", 0) or 0), int(net.get("second_channel", 0) or 0),
               net.get("band") or "", net.get("phy_mode") or "",
               net.get("security") or "", 1 if net.get("is_hidden") else 0)
        old = conn.execute("SELECT bssid FROM networks WHERE bssid=?", (bssid,)).fetchone()
        if old:
            conn.execute(
                "UPDATE networks SET ssid=?, rssi=?, channel=?, second_channel=?, band=?, "
                "phy_mode=?, security=?, is_hidden=?, last_seen=?, seen_count=seen_count+1, "
                "is_present=1 WHERE bssid=?",
                row + (now, bssid))
            updated += 1
        else:
            conn.execute(
                "INSERT INTO networks (bssid, ssid, rssi, channel, second_channel, band, "
                "phy_mode, security, is_hidden, first_seen, last_seen, seen_count, is_present) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,1,1)",
                (bssid,) + row + (now, now))
            added += 1
        present.append(bssid)

    # 本轮未出现的网络标记为不可见
    if present:
        qmarks = ",".join("?" * len(present))
        conn.execute(
            f"UPDATE networks SET is_present=0 WHERE is_present=1 AND bssid NOT IN ({qmarks})",
            present)
    else:
        conn.execute("UPDATE networks SET is_present=0 WHERE is_present=1")

    conn.execute("INSERT INTO scan_history (scanned_at, network_count) VALUES (?,?)",
                 (now, len(present)))
    conn.commit()

    if verbose:
        print(f"[{now}] snapshot: {len(present)} networks | +{added} new | "
              f"~{updated} updated | db_total={conn.execute('SELECT COUNT(*) FROM networks').fetchone()[0]}")
    return added, updated, len(present)


def fetch_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def sse_blocks(url, timeout=120):
    """读取 SSE 流，逐个产出完整事件块（以空行分隔）。纯标准库实现。"""
    req = urllib.request.Request(url, headers={"Accept": "text/event-stream"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        buf = b""
        while True:
            chunk = resp.read(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n\n" in buf:
                block, buf = buf.split(b"\n\n", 1)
                yield block


def parse_sse_data(block):
    """从 SSE 事件块中提取 data: 行内容。"""
    lines = []
    for line in block.decode("utf-8", errors="replace").splitlines():
        if line.startswith("data:"):
            lines.append(line[5:].lstrip())
    return "\n".join(lines)


def run_collect(args):
    base = f"http://{args.host}"
    stream_url = f"{base}/api/scan/stream"
    export_url = f"{base}/api/scan/export?format=json"
    db_path = args.db

    conn = connect_db(db_path)
    print(f"[i] 数据库: {os.path.abspath(db_path)}")
    print(f"[i] 开发板: {base}  (SSE: {stream_url})")
    if args.poll_only:
        print("[i] 模式: 轮询 /api/scan/export")
    else:
        print("[i] 模式: SSE 实时流（断线自动重连）")

    # 首次尝试快照，确认开发板在线
    try:
        snap = fetch_json(export_url, timeout=10)
        ingest_snapshot(conn, snap)
        print("[i] 开发板在线，初始快照已入库。")
    except Exception as e:
        print(f"[!] 无法连接开发板（{e}）")
        print("[!] 请确认：1) 电脑已连接热点 yuuhikui；2) 浏览器能打开 "
              f"http://{args.host}/")
        if args.once:
            return 1

    if args.once:
        return 0

    if args.poll_only:
        interval = args.interval
        print(f"[i] 轮询周期 {interval}s，Ctrl+C 停止。")
        while True:
            try:
                snap = fetch_json(export_url, timeout=min(interval + 10, 30))
                ingest_snapshot(conn, snap)
            except Exception as e:
                print(f"[!] 轮询失败: {e}，{interval}s 后重试")
            time.sleep(interval)

    # SSE 主循环
    retry = 2
    while True:
        try:
            for block in sse_blocks(stream_url):
                data = parse_sse_data(block)
                if not data:
                    continue
                try:
                    payload = json.loads(data)
                except json.JSONDecodeError:
                    continue
                if payload.get("status") == "success":
                    ingest_snapshot(conn, payload)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[!] 流中断: {e}，{retry}s 后重连...")
        time.sleep(retry)
        retry = min(retry * 2, 30)
    conn.close()
    return 0


def run_query(args):
    conn = connect_db(args.db)
    sql = ("SELECT bssid, ssid, band, channel, rssi, security, phy_mode, "
           "first_seen, last_seen, seen_count, is_present FROM networks WHERE 1=1")
    params = []
    if args.name:
        if args.exact:
            sql += " AND ssid = ? COLLATE NOCASE"
            params.append(args.name)
        else:
            sql += " AND ssid LIKE ? COLLATE NOCASE"
            params.append(f"%{args.name}%")
    if args.band:
        sql += " AND band = ?"
        params.append(args.band)
    if args.security:
        sql += " AND security LIKE ?"
        params.append(f"%{args.security}%")
    if args.channel is not None:
        sql += " AND channel = ?"
        params.append(args.channel)
    if args.min_rssi is not None:
        sql += " AND rssi >= ?"
        params.append(args.min_rssi)
    if args.present_only:
        sql += " AND is_present = 1"
    sql += " ORDER BY band, channel, rssi DESC LIMIT ?"
    params.append(args.limit)

    rows = conn.execute(sql, params).fetchall()
    if not rows:
        print("(无匹配记录)")
        return
    hdr = ("BSSID", "SSID", "BAND", "CH", "RSSI", "SECURITY", "PHY",
           "FIRST_SEEN", "LAST_SEEN", "SEEN", "PRESENT")
    widths = [max(len(h), max((len(str(r[i])) for r in rows), default=0)) for i, h in enumerate(hdr)]
    print("  ".join(h.ljust(w) for h, w in zip(hdr, widths)))
    for r in rows:
        print("  ".join(str(v).ljust(w) for v, w in zip(r, widths)))
    print(f"\n{len(rows)} 条记录")


def run_stats(args):
    conn = connect_db(args.db)
    total, present = conn.execute(
        "SELECT COUNT(*), SUM(is_present) FROM networks").fetchone()
    total = total or 0
    present = present or 0
    avg_rssi = conn.execute("SELECT AVG(rssi) FROM networks WHERE is_present=1").fetchone()[0]
    hist = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]

    print(f"数据库:       {os.path.abspath(args.db)}")
    print(f"历史快照轮数: {hist}")
    print(f"累计发现 AP:  {total}")
    print(f"当前可见:     {present}")
    if present:
        print(f"平均信号:     {avg_rssi:.0f} dBm")
    print("\n按频段:")
    for band, cnt in conn.execute(
            "SELECT band, COUNT(*) FROM networks GROUP BY band ORDER BY 2 DESC"):
        print(f"  {band or '(未知)':<10} {cnt}")
    print("按加密:")
    for sec, cnt in conn.execute(
            "SELECT security, COUNT(*) FROM networks GROUP BY security ORDER BY 2 DESC"):
        print(f"  {(sec or '(未知)'):<20} {cnt}")


def run_export(args):
    conn = connect_db(args.db)
    rows = conn.execute(
        "SELECT bssid, ssid, band, channel, second_channel, rssi, phy_mode, security, "
        "is_hidden, first_seen, last_seen, seen_count, is_present FROM networks "
        "ORDER BY band, channel, rssi DESC").fetchall()
    cols = ("bssid", "ssid", "band", "channel", "second_channel", "rssi",
            "phy_mode", "security", "is_hidden", "first_seen", "last_seen",
            "seen_count", "is_present")

    def esc(v):
        s = str(v if v is not None else "")
        return f'"{s.replace(chr(34), chr(34) * 2)}"' if any(c in s for c in ',"\n') else s

    out = args.output or "scan_networks.csv"
    with open(out, "w", encoding="utf-8", newline="") as f:
        f.write(",".join(cols) + "\n")
        for r in rows:
            f.write(",".join(esc(v) for v in r) + "\n")
    print(f"已导出 {len(rows)} 条记录 -> {os.path.abspath(out)}")


def run_dedup(args):
    conn = connect_db(args.db)
    # 1) 主键完整性检查（BSSID 主键本身保证无重复）
    dup = conn.execute(
        "SELECT bssid, COUNT(*) c FROM networks GROUP BY bssid HAVING c > 1").fetchall()
    print(f"[i] 重复 BSSID 记录数: {len(dup)}" + ("（主键约束生效，正常为 0）" if not dup else ""))

    # 2) 大小写差异导致的伪重复（按小写 BSSID 统计）
    dup2 = conn.execute(
        "SELECT COUNT(*) FROM (SELECT LOWER(bssid) b FROM networks GROUP BY b "
        "HAVING COUNT(DISTINCT bssid) > 1)").fetchone()[0]
    print(f"[i] 大小写伪重复组数: {dup2}")

    # 3) 失效记录（is_present=0 且超过 N 天未见）
    stale = 0
    if args.stale_days:
        cutoff = (datetime.datetime.now() -
                  datetime.timedelta(days=args.stale_days)).isoformat()
        stale = conn.execute(
            "SELECT COUNT(*) FROM networks WHERE is_present=0 AND last_seen < ?",
            (cutoff,)).fetchone()[0]
        print(f"[i] 超过 {args.stale_days} 天未见的失效记录: {stale}")
        if args.purge and stale:
            conn.execute(
                "DELETE FROM networks WHERE is_present=0 AND last_seen < ?", (cutoff,))
            conn.commit()
            print(f"[✓] 已清理 {stale} 条失效记录")

    total = conn.execute("SELECT COUNT(*) FROM networks").fetchone()[0]
    print(f"[i] 清理后库内记录总数: {total}")


def main():
    ap = argparse.ArgumentParser(
        description="yuuhikui (ESP32-C5) 扫描数据流式入库工具（SSE + SQLite 增量更新 + 去重）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("collect", help="SSE 流式接收扫描数据并增量入库")
    p.add_argument("--host", default=DEFAULT_HOST, help=f"开发板地址（默认 {DEFAULT_HOST}）")
    p.add_argument("--db", default=DEFAULT_DB, help="SQLite 数据库文件")
    p.add_argument("--once", action="store_true", help="只拉取一轮快照后退出")
    p.add_argument("--poll-only", action="store_true", help="改用轮询 /api/scan/export")
    p.add_argument("--interval", type=int, default=30, help="轮询模式间隔秒数（默认 30）")
    p.set_defaults(fn=run_collect)

    p = sub.add_parser("query", help="查询已入库的扫描记录")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--ssid", "--name", dest="name", help="SSID/名称模糊匹配（大小写不敏感）")
    p.add_argument("--exact", action="store_true", help="名称精确匹配（配合 --ssid/--name）")
    p.add_argument("--band", help='频段过滤，如 "2.4 GHz" / "5 GHz"')
    p.add_argument("--security", help="加密方式模糊匹配，如 WPA2 / Open")
    p.add_argument("--channel", type=int, help="信道过滤")
    p.add_argument("--min-rssi", type=int, help="最小信号（dBm）")
    p.add_argument("--present-only", action="store_true", help="仅当前可见")
    p.add_argument("--limit", type=int, default=100, help="最多显示条数（默认 100）")
    p.set_defaults(fn=run_query)

    p = sub.add_parser("stats", help="统计概览")
    p.add_argument("--db", default=DEFAULT_DB)
    p.set_defaults(fn=run_stats)

    p = sub.add_parser("export", help="导出全部记录为 CSV")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("-o", "--output", help="输出文件（默认 scan_networks.csv）")
    p.set_defaults(fn=run_export)

    p = sub.add_parser("dedup", help="去重完整性检查与失效清理")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--stale-days", type=int, help="按此天数判定失效记录")
    p.add_argument("--purge", action="store_true", help="同时删除失效记录")
    p.set_defaults(fn=run_dedup)

    args = ap.parse_args()
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        print("\n已停止。")
        return 0


if __name__ == "__main__":
    sys.exit(main())
