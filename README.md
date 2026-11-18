# FinalDance · ESP32-C5 无线扫描与安全评估平台

![Platform](https://img.shields.io/badge/Platform-Windows-0078D4)
![Python](https://img.shields.io/badge/Python-3.11-3776AB)
![PySide6](https://img.shields.io/badge/PySide6-6.12-41CD52)
![ESP-IDF](https://img.shields.io/badge/ESP--IDF-v6.0.2-E7352C)
![License](https://img.shields.io/badge/Firmware-MIT-yellow)

一套从 **ESP32-C5 固件** 到 **桌面分析台** 的完整无线网络测绘工具链：开发板负责扫描与数据流，PC 端负责入库、分析、安全评估与可视化。

> 固件基于 [Evil-Project-Team/ESP32-C5-J4CK3D](https://github.com/Evil-Project-Team/ESP32-C5-J4CK3D)（MIT）改造，桌面端与数据链路为本项目新增。

---

## 目录

- [功能特性](#功能特性)
- [系统架构](#系统架构)
- [仓库结构](#仓库结构)
- [环境要求](#环境要求)
- [快速开始](#快速开始)
- [桌面分析台](#桌面分析台)
- [命令行工具](#命令行工具)
- [Web 控制台](#web-控制台)
- [数据库结构](#数据库结构)
- [配置说明](#配置说明)
- [日志与排障](#日志与排障)
- [安全与合规](#安全与合规)
- [许可协议](#许可协议)

---

## 功能特性

### 固件（ESP32-C5）
- **Wi-Fi 扫描**：SSID / BSSID / RSSI / 信道 / 频段 / PHY / 加密方式，含隐藏网络
- **数据流推送**：`/api/scan/stream`（SSE）持续输出快照，也支持 `/api/scan/export` 轮询，`/api/scanstream/control` 可远程开关自动扫描
- **抓包嗅探**：`/api/sniff/start|stop|packets`
- **板载 Web 界面**：赛博朋克风格控制台，默认热点 `yuuhikui`，管理页 `http://192.168.4.1/`
- **天线与重启控制**：`/api/antenna`、`/api/reboot`
- **系统信息**：`/api/system-info`（芯片型号、IDF 版本、MAC、剩余堆）

### 桌面分析台（PySide6）
- **网络总览**：状态 / SSID / BSSID / 频段 / 信道 / 信号 / 加密 / PHY / 首次与末次可见 / 出现次数
- **搜索与过滤**：按名称、加密、频段、信道、最低信号、仅在线过滤
- **统计与导出**：总数、在线数、隐藏网络、开放网络等概览，一键导出 CSV
- **设备识别**：结合厂商、型号、设备类型与判定依据，记录到 `device_knowledge`
- **安全评估**：非侵入式风险分级（严重 / 高危 / 较低 / 良好）与 A–D 安全等级
- **同名 WiFi 合并**：多个接入点按 SSID 折叠，展开后单独查看每个 BSSID；执行操作时可手动选择目标接入点及其登录 IP
- **设备管理**：打开管理页、自动登录验证、加入白名单、自动切换 WiFi
- **经验模型**：全局记录尝试过的账号口令，成功保留并优先复用，失败自动剔除
- **fcc 撞号**：按校园 Portal 规则批量尝试账号，需输入启用口令才能开启，运行中可随时停止
- **稳定性**：单实例运行、命名互斥体防多开、崩溃堆栈落盘、UI 刷新去抖

### 数据链路
- SSE 流式接收 + SQLite 增量入库，WAL 模式读写并发
- 以 BSSID 为主键去重，记录首末可见时间与出现次数
- 支持一次性采集、轮询模式、失效记录清理

---

## 系统架构

```
┌─────────────────────┐   Wi-Fi 热点 yuuhikui    ┌──────────────────────────┐
│   ESP32-C5 固件      │ ◄──────────────────────► │  PC（Windows）            │
│  FinalDance/        │   HTTP / SSE            │                          │
│  · 扫描 + 嗅探       │   http://192.168.4.1    │  wifi_scan_db.py  采集入库 │
│  · Web 控制台        │                         │         │                │
└─────────────────────┘                         │         ▼                │
                                                 │    scans.db (SQLite)      │
                                                 │         │                │
                                                 │   ┌─────┴──────┐         │
                                                 │   ▼            ▼         │
                                                 │ wifi_analyzer  wifi_scan_ │
                                                 │ （桌面分析台）  gui（网页） │
                                                 └──────────────────────────┘
```

---

## 仓库结构

```
.
├── FinalDance/               # ESP32-C5 固件（ESP-IDF 工程）
│   ├── main/                 #   main.c / web_server.c / wifi_sniffer.c ...
│   ├── managed_components/   #   组件依赖（cJSON、led_strip）
│   ├── CMakeLists.txt
│   ├── dependencies.lock
│   └── README.md / LICENSE
├── wifi_analyzer.py          # 桌面分析台（PySide6 + QtWebEngine）
├── wifi_scan_db.py           # 扫描数据流式入库 / 查询 / 统计 / 导出 / 去重 CLI
├── wifi_scan_gui.py          # 本地 Web 控制台（采集状态 + 数据库浏览）
├── test_wifi_analyzer.py     # 桌面端单元测试
├── gen_manual_pdf.py         # 生成软件说明书 PDF
├── gen_source_pdf.py         # 生成源码汇编 PDF
├── start_analyzer.bat        # 一键启动桌面分析台
├── start_analyzer.ps1        #   启动器（环境检查、单实例、失败提示）
├── config.json               # 运行配置（AI 接口、白名单设备、fcc 口令）
├── scans.db                  # 扫描数据库（SQLite）
└── output/                   # 生成的文档与材料（本地保留，不提交）
```

---

## 环境要求

| 组件 | 版本 / 说明 |
| --- | --- |
| 操作系统 | Windows 10/11 |
| Python | 3.11（开发环境为 ESP-IDF 自带 venv） |
| PySide6 | 6.12.0（含 `PySide6-Essentials` 与 QtWebEngine） |
| 开发板 | ESP32-C5，ESP-IDF v6.0.2 |
| 网络 | PC 需连接开发板热点 `yuuhikui`（默认口令 `h4ck3rm4n`） |

安装桌面端依赖：

```powershell
pip install PySide6-Essentials
pip install PySide6-WebEngine   # QtWebEngine，用于内嵌管理页与自动登录
```

固件编译烧录（ESP-IDF 环境）：

```powershell
cd FinalDance
idf.py set-target esp32c5
idf.py build flash monitor
```

---

## 快速开始

```powershell
# 1) 连接开发板热点 yuuhikui
# 2) 启动桌面分析台（会自动检查 Python、开发板连通性并拉起进程）
.\start_analyzer.bat

# 或者先采集一批数据再分析
python wifi_scan_db.py collect --db scans.db
python wifi_scan_db.py stats --db scans.db
```

启动器会完成：

1. 检查 venv Python 是否存在
2. 检测是否已有分析台在运行（有则切换到前台）
3. 探测热点与开发板 `/api/system-info`
4. 以独立进程启动 `wifi_analyzer.py`，并校验进程存活
5. 异常时弹窗提示，同时把错误写入日志

---

## 桌面分析台

左侧为网络列表与详情，右侧为操作记录。

| 区域 | 说明 |
| --- | --- |
| 工具栏第一行 | 授权设备选择、打开管理页、自动登录验证、加入白名单、自动切换 WiFi |
| 工具栏第二行 | `fcc`（撞号）、账号模式（随机 / 递增）、起始号、数量、间隔、同名合并开关 |
| 网络表格 | 点击分组行可展开 / 折叠同名 SSID 下的接入点 |
| 评估详情 | 选中行后在表格下方整行显示判定依据 |
| 操作记录 | 记录登录、撞号、评估等操作过程，可回溯 |

安全等级约定：

| 等级 | 场景 |
| --- | --- |
| A | WPA2 / WPA3 正常加密 |
| B | 隐藏 SSID 或疑似默认命名 |
| C | WPA1 / TKIP 等已不推荐的加密 |
| D | 开放网络或 WEP |

> 评估仅基于扫描元数据（加密方式、SSID 命名、隐藏状态），不主动发起攻击。

---

## 命令行工具

`wifi_scan_db.py`：

| 子命令 | 作用 | 常用参数 |
| --- | --- | --- |
| `collect` | SSE 流式接收扫描数据并增量入库 | `--host`、`--db`、`--once`、`--poll-only`、`--interval` |
| `query` | 按 SSID / 频段 / 加密 / 信道 / 信号查询 | `--ssid`、`--exact`、`--band`、`--security`、`--min-rssi`、`--present-only`、`--limit` |
| `stats` | 统计概览 | `--db` |
| `export` | 导出全部记录为 CSV | `-o` / `--output` |
| `dedup` | 去重检查与失效记录清理 | `--stale-days`、`--purge` |

```powershell
python wifi_scan_db.py collect --once          # 只采集一轮
python wifi_scan_db.py query --ssid JISU --present-only
python wifi_scan_db.py export -o networks.csv
```

运行桌面端单元测试：

```powershell
python -m unittest test_wifi_analyzer -v
```

---

## Web 控制台

```powershell
python wifi_scan_gui.py --port 8000
```

浏览器访问 `http://127.0.0.1:8000`，可查看采集状态、开发板信息、统计信息与数据库表格；默认仅监听本机。

---

## 数据库结构

`scans.db`（SQLite，WAL 模式）：

| 表 | 说明 |
| --- | --- |
| `networks` | 网络主表，以 `bssid` 为主键，记录首末可见时间与出现次数 |
| `scan_history` | 每轮扫描的时间序列快照 |
| `device_knowledge` | 设备识别结果：厂商、型号、类型、置信度、依据、登录 IP、默认账号 |
| `cred_experience` | 全局账号口令经验库：`status='ok'` 优先复用，失败即删除 |
| `brute_state` | 撞号进度（前缀、下一个序号、已尝试次数） |
| `brute_tried` | 已尝试过的账号序号，避免重复 |
| `sec_failed_creds` | 历史失败记录（早期版本遗留表） |

常用查询：

```powershell
python wifi_scan_db.py query --present-only --limit 20
```

---

## 配置说明

`config.json` 示例字段：

| 字段 | 说明 |
| --- | --- |
| `base_url` / `api_key` / `model` | AI 识别接口（OpenAI 兼容格式） |
| `allowed_devices` | 授权设备白名单：名称、IP、BSSID、SSID |
| `fcc_password` | fcc 撞号功能启用口令，缺省为 `000000` |

> 请使用自己的 API Key。该文件可能包含敏感信息，公开仓库前请确认是否需要移除。

---

## 日志与排障

| 日志 | 位置 | 内容 |
| --- | --- | --- |
| 崩溃日志 | `%TEMP%\wifi_analyzer_fault.log` | 崩溃堆栈、未捕获异常、启动期错误 |
| 启动器日志 | `%TEMP%\wifi_analyzer_launcher.log` | 启动 / 跳过 / 失败记录 |
| 标准错误 | `%TEMP%\wifi_analyzer_err.log` | 启动时 stderr 输出（faulthandler） |

常见问题：

- **双击启动后窗口一闪而过**：查看启动器日志与崩溃日志末尾
- **提示开发板不可达**：确认已连接热点 `yuuhikui`，浏览器能打开 `http://192.168.4.1/`
- **数据库被占用**：程序为单实例运行；若仍有进程残留，在任务管理器结束对应的 `pythonw.exe`
- **界面卡顿**：数据未变化时表格不会重建；若持续卡顿请检查 `scans.db` 体积与后台采集频率

---

## 安全与合规

本项目仅用于 **自有网络、实验室环境或已获得书面授权的目标** 的网络安全研究与教学。

- 安全评估为 **非侵入式**：仅依据扫描到的公开元数据分级，不发起任何攻击
- `fcc` 撞号默认关闭，需要口令启用，且会记录全部尝试行为
- 请勿将本工具用于未经授权的网络探测、接入或数据获取，由此产生的一切后果由使用者自行承担
- 上传数据前请删除 `config.json` 中的密钥与 `scans.db` 中的账号信息

---

## 许可协议

- 固件部分（`FinalDance/`）继承上游 [ESP32-C5-J4CK3D](https://github.com/Evil-Project-Team/ESP32-C5-J4CK3D) 的 MIT 许可，版权归 Evil-Project-Team 所有
- 桌面端与数据链路代码仅用于学习与研究，请遵守所在地法律法规
