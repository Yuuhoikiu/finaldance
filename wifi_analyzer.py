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
import sqlite3
import sys
import threading
import time
import urllib.request
from datetime import datetime

import wifi_scan_db as wdb  # 复用 SSE 读取与增量入库函数

from PySide6.QtCore import Qt, QTimer, QObject, QItemSelectionModel, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QLineEdit, QComboBox, QCheckBox, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QFrame, QMessageBox, QFileDialog,
    QAbstractItemView, QStyleFactory, QListWidget, QStackedWidget,
    QTextEdit)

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
        for text in ("网络分析", "开发板控制", "设备识别", "安全评估", "设置"):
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
        self.stack.addWidget(self._build_settings_page())         # 4 设置
        root.addWidget(self.stack, 1)

    def _on_nav_changed(self, index):
        self.stack.setCurrentIndex(index)
        if index == 1:
            self._board_refresh()
        elif index == 2:
            self.refresh_devices()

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
            f"- 默认密码: {k.get('default_password') or '未获取'}\n"
            f"- 置信度: {k.get('confidence') or '未知'}\n"
            f"- 判断依据: {k.get('basis') or '—'}")

    @staticmethod
    def _knowledge_ensure_cols(conn):
        """确保 device_knowledge 表存在且包含所需列（兼容旧表迁移）。"""
        conn.execute(
            "CREATE TABLE IF NOT EXISTS device_knowledge ("
            "bssid TEXT PRIMARY KEY, ssid TEXT, band TEXT, vendor TEXT, "
            "model TEXT, device_type TEXT, default_password TEXT, "
            "confidence TEXT, basis TEXT, raw TEXT, created_at TEXT)")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(device_knowledge)")}
        if "default_password" not in cols:
            conn.execute("ALTER TABLE device_knowledge ADD COLUMN default_password TEXT")

    def _knowledge_lookup(self, bssids):
        if not bssids:
            return {}
        out = {}
        try:
            conn = sqlite3.connect(self.db_path, timeout=10)
            self._knowledge_ensure_cols(conn)
            rows = conn.execute(
                "SELECT bssid, ssid, band, vendor, model, device_type, "
                "default_password, confidence, basis, raw "
                "FROM device_knowledge "
                "WHERE bssid IN (%s)"
                % ",".join("?" * len(bssids)), list(bssids)).fetchall()
            conn.close()
            for r in rows:
                out[r[0]] = {
                    "ssid": r[1], "band": r[2], "vendor": r[3],
                    "model": r[4], "device_type": r[5],
                    "default_password": r[6], "confidence": r[7],
                    "basis": r[8], "raw": r[9],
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
                    "default_password, confidence, basis, raw, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (e.get("bssid"), e.get("ssid"), e.get("band"),
                     e.get("vendor"), e.get("model"), e.get("device_type"),
                     e.get("default_password"), e.get("confidence"),
                     e.get("basis"), e.get("raw", ""), now))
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
            "3. 请同时给出该设备厂商/型号最常见的默认管理密码（如 admin/admin、"
            "默认口令字典中的典型值）；若不确定，给出可能默认密码列表并标注"
            "【需人工核实】。\n"
            "4. 判断依据中请说明你是如何得出结论的（OUI 匹配/SSID 规律/公开资料联想）。\n\n"
            "网络数据(JSON):\n" + json.dumps(nets, ensure_ascii=False, indent=2) +
            "\n\n仅输出 JSON 数组（不要输出任何解释文字或 Markdown 代码块标记），"
            "数组元素格式：\n"
            '[{"bssid":"<原BSSID>","ssid":"<原SSID>","band":"<原band>",'
            '"vendor":"<推测厂商>","model":"<推测型号>","device_type":"<设备类型>",'
            '"default_password":"<默认管理密码，多个用;分隔>",'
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
        return self._make_placeholder_page(
            "安全评估",
            "非侵入式口令安全检测：匹配默认口令字典与弱密码策略，\n"
            "输出包含设备配置状态与口令强度的结构化安全评估报告。\n\n功能规划中，敬请期待。")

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
