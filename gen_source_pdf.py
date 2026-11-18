#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
生成软件著作权登记源程序 PDF：前 30 页 + 后 30 页，每页 50 行。
页眉标注软件全称与版本号，右上角页码。
"""

import os
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.colors import black, grey

BASE = r"C:\Users\24177\Desktop\isdf"
SOFT_NAME = "基于Esp32c5u的双频无线局域网扫描及综合安全系统"
VERSION = "V1.0"
LINES_PER_PAGE = 50
FRONT_PAGES = 30
BACK_PAGES = 30

# 源代码文件顺序
FILES = [
    os.path.join(BASE, "wifi_analyzer.py"),
    os.path.join(BASE, "wifi_scan_db.py"),
    os.path.join(BASE, "wifi_scan_gui.py"),
    os.path.join(BASE, "test_wifi_analyzer.py"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "main.c"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "menu.c"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "menu.h"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "web_server.c"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "web_server.h"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "wifi_init.c"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "wifi_sniffer.c"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "wifi_sniffer.h"),
    os.path.join(BASE, "ESP32-C5-J4CK3D", "main", "board_config.h"),
]

# 注册字体
FONT_DIR = r"C:\Windows\Fonts"
pdfmetrics.registerFont(TTFont("SimSun", os.path.join(FONT_DIR, "simsun.ttc")))
pdfmetrics.registerFont(TTFont("SimHei", os.path.join(FONT_DIR, "simhei.ttf")))
pdfmetrics.registerFont(TTFont("Consolas", os.path.join(FONT_DIR, "consola.ttf")))


def collect_lines():
    """按顺序读取所有文件，返回 (总行列表, 文件名标注列表)。"""
    all_lines = []
    for fp in FILES:
        if not os.path.exists(fp):
            continue
        rel = os.path.relpath(fp, BASE)
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        lines = raw.splitlines()
        # 记录每个文件边界（用于在代码中插入文件名注释行）
        all_lines.append(f"// ============ 文件: {rel} ============")
        for ln in lines:
            all_lines.append(ln)
    return all_lines


def draw_page(c, lines_slice, page_no, start_line_no):
    """绘制一页：页眉 + 50 行代码 + 页脚页码。"""
    w, h = A4
    # 页眉：软件全称 + 版本号（左侧），页码（右侧）
    c.setFont("SimHei", 9)
    c.setFillColor(black)
    header_text = f"{SOFT_NAME}  {VERSION}"
    c.drawString(20 * mm, h - 15 * mm, header_text)
    # 右侧页码
    c.setFont("SimSun", 9)
    c.drawRightString(w - 15 * mm, h - 15 * mm, f"第 {page_no} 页")
    # 分隔线
    c.setStrokeColor(grey)
    c.setLineWidth(0.5)
    c.line(20 * mm, h - 18 * mm, w - 20 * mm, h - 18 * mm)

    # 代码正文（用宋体渲染，兼容中文注释与等宽 ASCII）
    c.setFont("SimSun", 8.5)
    c.setFillColor(black)
    top = h - 24 * mm
    line_height = 5.1 * mm
    for i, line in enumerate(lines_slice):
        # 截断过长的行（按显示宽度估算，ASCII 半角、中文全角）
        disp = line
        if len(line) > 130:
            disp = line[:129] + "…"
        # 行号
        lineno = start_line_no + i
        c.setFont("SimSun", 8.5)
        c.drawString(15 * mm, top - i * line_height, f"{lineno:>5}  ")
        c.drawString(27 * mm, top - i * line_height, disp)

    # 页脚
    c.setFont("SimSun", 8)
    c.setFillColor(grey)
    c.drawCentredString(w / 2, 12 * mm, f"—— {SOFT_NAME} {VERSION} ——")


def build_pdf(out_path, lines, page_indices, page_label_start):
    c = canvas.Canvas(out_path, pagesize=A4)
    w, h = A4
    for idx, page_no in enumerate(page_indices):
        start = page_no * LINES_PER_PAGE
        end = start + LINES_PER_PAGE
        slice_ = lines[start:end]
        if not slice_:
            break
        draw_page(c, slice_, page_label_start + idx, start + 1)
        c.showPage()
    c.save()


def build_separator_page(c, text):
    """分隔页：标注前30页/后30页。"""
    w, h = A4
    c.setFont("SimHei", 18)
    c.setFillColor(black)
    c.drawCentredString(w / 2, h / 2, text)


def build_merged_pdf(out_path, lines, front_indices, back_indices):
    """前30页 + 分隔页 + 后30页（后30页重新从第1页编号）。"""
    c = canvas.Canvas(out_path, pagesize=A4)
    # 前 30 页
    for idx, page_no in enumerate(front_indices):
        start = page_no * LINES_PER_PAGE
        slice_ = lines[start:start + LINES_PER_PAGE]
        draw_page(c, slice_, idx + 1, start + 1)
        c.showPage()
    # 分隔页
    build_separator_page(c, "—— 以下为源程序后 30 页 ——")
    c.showPage()
    # 后 30 页（重新从第 1 页编号）
    for idx, page_no in enumerate(back_indices):
        start = page_no * LINES_PER_PAGE
        slice_ = lines[start:start + LINES_PER_PAGE]
        draw_page(c, slice_, idx + 1, start + 1)
        c.showPage()
    c.save()


def main():
    lines = collect_lines()
    total = len(lines)
    total_pages = (total + LINES_PER_PAGE - 1) // LINES_PER_PAGE
    print(f"[i] 源代码总行数: {total}")
    print(f"[i] 总页数(每页{LINES_PER_PAGE}行): {total_pages}")

    out_dir = os.path.join(BASE, "output", "srca-20261025", "source_code")
    os.makedirs(out_dir, exist_ok=True)

    if total_pages <= FRONT_PAGES + BACK_PAGES:
        # 全部提交
        page_indices = list(range(total_pages))
        out_path = os.path.join(out_dir, "源程序_全部.pdf")
        build_pdf(out_path, lines, page_indices, 1)
        print(f"[i] 代码不足60页，全部提交 -> {out_path} ({total_pages} 页)")
    else:
        # 前30页 + 后30页
        front = list(range(FRONT_PAGES))
        back = list(range(total_pages - BACK_PAGES, total_pages))
        # 前30页
        out_front = os.path.join(out_dir, "源程序_前30页.pdf")
        build_pdf(out_front, lines, front, 1)
        print(f"[i] 前30页 -> {out_front}")
        # 后30页
        out_back = os.path.join(out_dir, "源程序_后30页.pdf")
        build_pdf(out_back, lines, back, FRONT_PAGES + 1)
        print(f"[i] 后30页 -> {out_back}")

    # 始终生成"全部源代码"完整 PDF
    all_pages = list(range(total_pages))
    out_all = os.path.join(out_dir, "源程序_完整版.pdf")
    build_pdf(out_all, lines, all_pages, 1)
    print(f"[i] 完整版(全部源代码) -> {out_all} ({total_pages} 页)")

    # 合并前30页 + 后30页到单个 PDF（后30页重新编号，加分隔页）
    out_merged = os.path.join(out_dir, "源程序_前30页_后30页.pdf")
    build_merged_pdf(out_merged, lines, front, back)
    print(f"[i] 前30+后30合并版 -> {out_merged} (共 {FRONT_PAGES + BACK_PAGES + 1} 页，含分隔页)")


if __name__ == "__main__":
    main()
