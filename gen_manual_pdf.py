#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成软件（操作）说明书 PDF。"""

import os
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.pdfgen import canvas as canvas_module
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, Table, TableStyle,
    ListFlowable, ListItem, PageBreak, NextPageTemplate
)
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.colors import HexColor

BASE = r"C:\Users\24177\Desktop\isdf"
OUT_DIR = os.path.join(BASE, "output", "srca-20261025")
SOFT_NAME = "基于Esp32c5u的双频无线局域网扫描及综合安全系统"
VERSION = "V1.0"

FONT_DIR = r"C:\Windows\Fonts"
pdfmetrics.registerFont(TTFont("SimSun", os.path.join(FONT_DIR, "simsun.ttc")))
pdfmetrics.registerFont(TTFont("SimHei", os.path.join(FONT_DIR, "simhei.ttf")))

PRIMARY = HexColor("#0d47a1")
LIGHT_BG = HexColor("#e8f0fb")
BORDER = HexColor("#9db8d8")
ROW_BG = HexColor("#f7fafd")

# 样式
st_body = ParagraphStyle("body", fontName="SimSun", fontSize=12, leading=22,
                         firstLineIndent=24, alignment=TA_JUSTIFY, spaceAfter=6)
st_body_noindent = ParagraphStyle("bodyni", fontName="SimSun", fontSize=12, leading=22,
                                  alignment=TA_JUSTIFY, spaceAfter=6)
st_h1 = ParagraphStyle("h1", fontName="SimHei", fontSize=16, leading=24,
                       textColor=colors.white, backColor=PRIMARY,
                       spaceBefore=18, spaceAfter=12, alignment=TA_LEFT,
                       leftIndent=10, rightIndent=10, borderPadding=(6, 10, 6, 10))
st_h2 = ParagraphStyle("h2", fontName="SimHei", fontSize=14, leading=22,
                       textColor=PRIMARY, spaceBefore=14, spaceAfter=8,
                       leftIndent=6, borderPadding=(0, 0, 0, 8))
st_h3 = ParagraphStyle("h3", fontName="SimHei", fontSize=13, leading=20,
                       textColor=HexColor("#333333"), spaceBefore=10, spaceAfter=6)
st_li = ParagraphStyle("li", fontName="SimSun", fontSize=12, leading=22, spaceAfter=3)

def P(text, style=st_body):
    return Paragraph(text, style)

def header_footer(canvas, doc):
    canvas.saveState()
    w, h = A4
    # 页眉
    canvas.setFont("SimSun", 9)
    canvas.setFillColor(HexColor("#666666"))
    canvas.drawCentredString(w/2, h - 12*mm, f"{SOFT_NAME} {VERSION}")
    canvas.setStrokeColor(HexColor("#cccccc"))
    canvas.setLineWidth(0.5)
    canvas.line(15*mm, h - 15*mm, w - 15*mm, h - 15*mm)
    # 页脚
    canvas.setFont("SimSun", 9)
    canvas.drawCentredString(w/2, 10*mm, f"第 {doc.page} 页")
    canvas.restoreState()

def cover_page(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setFillColor(HexColor("#444444"))
    canvas.setFont("SimHei", 15)
    canvas.drawCentredString(w/2, h - 180*mm, "计算机软件著作权登记材料")
    canvas.setFillColor(PRIMARY)
    canvas.setFont("SimHei", 26)
    canvas.drawCentredString(w/2, h - 205*mm, SOFT_NAME)
    canvas.setFillColor(HexColor("#333333"))
    canvas.setFont("SimSun", 16)
    canvas.drawCentredString(w/2, h - 225*mm, "软件（操作）说明书")
    canvas.setFillColor(HexColor("#555555"))
    canvas.setFont("SimSun", 14)
    canvas.drawCentredString(w/2, h - 242*mm, f"版本号：{VERSION}")
    canvas.restoreState()

doc = BaseDocTemplate(
    os.path.join(OUT_DIR, "stage3", "软件说明书.pdf"),
    pagesize=A4,
    leftMargin=20*mm, rightMargin=20*mm,
    topMargin=22*mm, bottomMargin=20*mm,
    title="软件说明书",
)

frame = Frame(doc.leftMargin, doc.bottomMargin,
              doc.width, doc.height, id="normal")

cover_template = PageTemplate(id="cover", frames=[frame], onPage=cover_page)
main_template = PageTemplate(id="main", frames=[frame], onPage=header_footer)
doc.addPageTemplates([cover_template, main_template])

story = []
story.append(NextPageTemplate("main"))
story.append(PageBreak())

# 说明书标题
story.append(P("软件（操作）说明书", st_h1))

story.append(P("第1章　软件概述", st_h2))
story.append(P("1.1 软件简介", st_h3))
story.append(P("基于Esp32c5u的双频无线局域网扫描及综合安全系统（以下简称“本系统”）V1.0，是一套面向无线网络监测与安全评估场景的双频 WLAN 扫描分析工具。本系统基于 ESP32-C5 芯片（支持 802.11 b/g/n，覆盖 2.4GHz 与 5GHz 双频段）构建嵌入式采集终端，配合 Windows 桌面分析软件，实现从“信号采集 → 流式入库 → 去重存储 → 统计分析 → 安全评估 → 数据导出”的全流程自动化处理。"))
story.append(P("本系统由两个协同工作的部分组成：", st_body_noindent))
story.append(ListFlowable([
    ListItem(P("<b>嵌入式采集端（ESP32-C5 固件）</b>：运行于 ESP32-C5 开发板，负责执行 WiFi 扫描与数据包嗅探，并通过内置 Web 服务对外提供 RESTful API 与 SSE 实时数据流接口。", st_li), leftIndent=24),
    ListItem(P("<b>桌面分析端（Python 应用）</b>：运行于个人计算机，负责接收采集端数据、写入 SQLite 数据库、提供图形化界面完成查询、统计、安全评估与导出等分析操作。", st_li), leftIndent=24),
], bulletType="1", bulletFontName="SimSun", bulletFontSize=12))

story.append(P("1.2 软件运行环境", st_h3))
env_data = [
    [Paragraph("<b>组成</b>", st_li), Paragraph("<b>运行环境</b>", st_li)],
    [Paragraph("嵌入式采集端", st_li), Paragraph("ESP32-C5 系列开发板，ESP-IDF v6.0.2 运行时", st_li)],
    [Paragraph("桌面分析端", st_li), Paragraph("Windows 10/11 操作系统，Python 3.11 运行时，PySide6 图形库，SQLite 3 数据库", st_li)],
]
env_tbl = Table(env_data, colWidths=[doc.width*0.22, doc.width*0.78])
env_tbl.setStyle(TableStyle([
    ("BACKGROUND", (0,0), (-1,0), LIGHT_BG),
    ("TEXTCOLOR", (0,0), (-1,0), PRIMARY),
    ("GRID", (0,0), (-1,-1), 0.5, BORDER),
    ("VALIGN", (0,0), (-1,-1), "TOP"),
    ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, ROW_BG]),
    ("TOPPADDING", (0,0), (-1,-1), 6),
    ("BOTTOMPADDING", (0,0), (-1,-1), 6),
    ("LEFTPADDING", (0,0), (-1,-1), 8),
    ("RIGHTPADDING", (0,0), (-1,-1), 8),
]))
story.append(env_tbl)
story.append(Spacer(1, 8))

story.append(P("1.3 软件主要功能", st_h3))
story.append(P("本系统主要功能包括：", st_body_noindent))
funcs = [
    "<b>双频 WiFi 扫描</b>：支持 2.4GHz 与 5GHz 双频段无线接入点扫描，获取 SSID、BSSID、信道、信号强度（RSSI）、频段、物理模式、加密方式等信息，支持识别隐藏网络。",
    "<b>数据流式采集与入库</b>：通过 SSE 实时流接收扫描数据，以 BSSID 为主键增量写入 SQLite 数据库，实现自动去重与历史累积。",
    "<b>网络检索与筛选</b>：支持按频段、加密方式、SSID 名称、最小信号强度、在线状态等多维度条件组合检索网络记录。",
    "<b>统计分析与可视化</b>：提供累计发现 AP 数、当前在线数、平均信号强度、历史快照轮数等统计指标，以及频段分布、加密方式分布的可视化呈现。",
    "<b>综合安全评估</b>：对扫描到的无线网络进行非侵入式风险分级（严重/高/低/提示）与安全等级评分（A/B/C/D），基于加密方式、SSID 命名特征、隐藏状态等元数据推断潜在口令隐患。",
    "<b>设备知识库管理</b>：结合厂商 OUI 归属识别与 AI 辅助分析，建立无线设备品牌、型号、设备类型、默认口令等知识库，支持录入、检索、编辑与删除。",
    "<b>数据导出与去重清理</b>：支持将网络记录导出为 CSV 文件，并提供伪重复检测与失效记录清理等数据维护功能。",
    "<b>开发板远程控制</b>：支持远程控制采集端的流式传输开关、扫描启停与重启等操作。",
]
story.append(ListFlowable(
    [ListItem(P(f, st_li), leftIndent=24) for f in funcs],
    bulletType="1", bulletFontName="SimSun", bulletFontSize=12))

story.append(P("第2章　软件安装与启动", st_h2))
story.append(P("2.1 采集端（ESP32-C5 固件）部署", st_h3))
story.append(ListFlowable([
    ListItem(P("使用 ESP-IDF 开发环境编译并烧录固件至 ESP32-C5 开发板。", st_li), leftIndent=24),
    ListItem(P("开发板上电后，自动广播热点（默认 SSID：<font face='Courier'>yuuhikui</font>），并启动内置 Web 服务。", st_li), leftIndent=24),
    ListItem(P("电脑连接该热点后，通过浏览器访问 <font face='Courier'>http://192.168.4.1</font> 可查看采集端网页控制界面。", st_li), leftIndent=24),
], bulletType="1", bulletFontName="SimSun", bulletFontSize=12))

story.append(P("2.2 桌面分析端启动", st_h3))
story.append(ListFlowable([
    ListItem(P("安装 Python 3.11 运行时及 PySide6-Essentials 依赖库。", st_li), leftIndent=24),
    ListItem(P("双击启动脚本（<font face='Courier'>start_analyzer.bat</font> 或 <font face='Courier'>start_analyzer.ps1</font>），脚本会自动检测 WiFi 连接、探测开发板状态并启动分析软件。", st_li), leftIndent=24),
    ListItem(P("也可在命令行执行：<font face='Courier'>python wifi_analyzer.py --db scans.db</font>。", st_li), leftIndent=24),
], bulletType="1", bulletFontName="SimSun", bulletFontSize=12))

story.append(P("2.3 系统初始化", st_h3))
story.append(P("软件首次启动时，若数据库文件不存在，会自动创建 networks（网络记录表）与 scan_history（扫描历史表）两张数据表，并建立相应索引，随后即可开始采集与分析。"))

story.append(P("第3章　功能操作说明", st_h2))
story.append(P("3.1 数据采集", st_h3))
story.append(P("桌面分析端内置数据同步线程，启动后自动连接采集端 /api/scan/stream SSE 接口，持续接收扫描数据并增量入库；同时支持通过 /api/scan/export 接口轮询拉取快照。界面“采集控制”区域提供“开始采集/停止采集”按钮，并可设置开发板地址与数据库文件路径。"))
story.append(P("3.2 网络列表浏览", st_h3))
story.append(P("在“网络”页面以表格形式展示所有已入库的无线网络，列包括：状态（在线/离线）、SSID、BSSID、频段、信道、信号强度、加密方式、物理模式、首次/末次可见时间、出现次数等。表格支持点击列头排序。"))
story.append(P("3.3 条件检索与筛选", st_h3))
story.append(P("通过顶部筛选栏可组合设置频段、加密方式、SSID 关键词、最小信号强度、仅在线等条件，点击“刷新”即可更新列表，支持模糊匹配与大小写不敏感检索。"))
story.append(P("3.4 统计概览", st_h3))
story.append(P("“统计”卡片实时展示 AP 总数、当前在线数、平均信号强度、历史快照轮数等指标，并以标签形式展示频段分布与加密方式分布，帮助用户快速掌握当前无线环境态势。"))
story.append(P("3.5 安全评估", st_h3))
story.append(P("“安全评估”页面基于扫描元数据对每个网络进行非侵入式风险分级与安全等级评分，不执行任何认证或密码尝试。系统根据加密方式（OPEN/WEP/WPA/WPA2/WPA3）、SSID 命名特征（如是否命中默认口令字典）、隐藏状态等因素，输出风险等级（严重/高/低/提示）与安全等级（A/B/C/D），并给出说明与建议。"))
story.append(P("3.6 设备知识库管理", st_h3))
story.append(P("系统支持通过厂商 OUI 在线查询识别设备厂商，并结合 AI 辅助分析生成设备知识库条目（厂商、型号、设备类型、默认口令、置信度、依据等），用户可对知识库进行检索、编辑、保存与删除。"))
story.append(P("3.7 数据导出与维护", st_h3))
story.append(ListFlowable([
    ListItem(P("<b>导出</b>：点击“导出 CSV”可将全部网络记录导出为 CSV 文件，便于外部工具二次分析。", st_li), leftIndent=24),
    ListItem(P("<b>去重清理</b>：设置失效天数后执行“去重”，可检测伪重复记录并清理长期未见的失效记录。", st_li), leftIndent=24),
], bulletType="bullet", bulletFontName="SimSun", bulletFontSize=12))
story.append(P("3.8 开发板远程控制", st_h3))
story.append(P("界面提供开发板数据流开关远程控制，可通过 /api/scanstream/* 接口启用或禁用采集端的流式传输，并可查询开发板系统信息与执行重启操作。"))

story.append(P("第4章　退出软件", st_h2))
story.append(P("点击窗口关闭按钮或按 Ctrl+C 即可退出软件。退出时系统会自动停止后台同步线程并释放数据库连接。"))

doc.build(story)
print("PDF generated:", os.path.join(OUT_DIR, "stage3", "软件说明书.pdf"))
