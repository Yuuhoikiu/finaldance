# WiFi 分析台启动脚本
# 用法: 双击 start_analyzer.bat 或运行  powershell -NoProfile -ExecutionPolicy Bypass -File start_analyzer.ps1

$ErrorActionPreference = "Stop"

$PY = "C:\Espressif\tools\python\v6.0.2\venv\Scripts\pythonw.exe"
$DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$SCRIPT = Join-Path $DIR "wifi_analyzer.py"
$DB = Join-Path $DIR "scans.db"
$SSID = "yuuhikui"
$BOARD = "192.168.4.1"
$WINTITLE = "WiFi 分析台 · Qt 桌面版"
$ERRLOG = Join-Path $env:TEMP "wifi_analyzer_err.log"
$LAUNCHLOG = Join-Path $env:TEMP "wifi_analyzer_launcher.log"

function Write-LaunchLog([string]$msg) {
    try {
        Add-Content -Path $LAUNCHLOG -Encoding UTF8 `
            -Value ("[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg)
    } catch { }
}

function Show-Fail([string]$title, [string]$msg) {
    Write-Host ""
    Write-Host "[错误] $msg" -ForegroundColor Red
    Write-LaunchLog "FAIL $title :: $msg"
    try {
        Add-Type -AssemblyName System.Windows.Forms
        [System.Windows.Forms.MessageBox]::Show($msg, $title, "OK", "Error") | Out-Null
    } catch { }
    Read-Host "按回车退出"
}

# 找出正在运行的分析台进程（按命令行匹配，避免误判其他 pythonw 程序）
function Get-AnalyzerProcess {
    try {
        @(Get-CimInstance Win32_Process `
                -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" `
                -ErrorAction Stop |
            Where-Object { $_.CommandLine -and $_.CommandLine -match 'wifi_analyzer\.py' })
    } catch {
        @()
    }
}

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "   WiFi 分析台  启动器" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""

# 0. 检查 Python
if (-not (Test-Path $PY)) {
    Show-Fail "WiFi 分析台启动失败" "未找到 venv Python：`n$PY"
    exit 1
}

# 1. 单实例检查：已在运行时不再重复启动，尽量把已有窗口切到前台
$running = Get-AnalyzerProcess
if ($running.Count -gt 0) {
    $pids = ($running | ForEach-Object { $_.ProcessId }) -join ", "
    Write-Host "[提示] 分析台已在运行（PID $pids），无需重复启动。" -ForegroundColor Yellow
    Write-LaunchLog "SKIP 已在运行 PID=$pids"
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic
        [Microsoft.VisualBasic.Interaction]::AppActivate($WINTITLE) | Out-Null
        Write-Host "[提示] 已将运行中的窗口切换到前台。" -ForegroundColor Green
    } catch {
        Write-Host "[提示] 请从任务栏切换到「WiFi 分析台」窗口。" -ForegroundColor DarkGray
    }
    Start-Sleep -Seconds 3
    exit 0
}

# 2. 检查 WiFi 是否连接开发板热点
$wifi = netsh wlan show interfaces 2>$null | Out-String
if ($wifi -match "SSID\s*:\s*$SSID") {
    Write-Host "[WiFi] 已连接到热点 $SSID" -ForegroundColor Green
} else {
    Write-Host "[WiFi] 未检测到 $SSID，尝试连接..." -ForegroundColor Yellow
    netsh wlan connect name=$SSID | Out-Null
    Start-Sleep -Seconds 5
}

# 3. 探测开发板是否就绪
$ready = $false
for ($i = 1; $i -le 6; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://$BOARD/api/system-info" -TimeoutSec 3 -UseBasicParsing
        if ($r.StatusCode -eq 200) {
            Write-Host "[开发板] 已就绪: $BOARD (第 ${i} 次探测)" -ForegroundColor Green
            $ready = $true
            break
        }
    } catch {
        Write-Host "[开发板] 探测中 (${i}/6)..." -ForegroundColor DarkGray
        Start-Sleep -Seconds 3
    }
}
if (-not $ready) {
    Write-Host ""
    Write-Host "[警告] 开发板暂不可达，软件仍会启动并在板子就绪后自动同步。" -ForegroundColor Yellow
    Write-Host "       请确认开发板已通电并广播热点 $SSID。" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "[启动] 正在打开 WiFi 分析台..." -ForegroundColor Cyan
Write-Host ""

# 4. 启动分析台（pythonw 独立进程，关闭本窗口不影响软件运行）
#    faulthandler + stderr 重定向：若日后崩溃/卡死可在日志中看到调用栈
Push-Location $DIR
$startError = $null
try {
    Start-Process -FilePath $PY `
        -ArgumentList @("-X", "faulthandler", "`"$SCRIPT`"", "--db", "`"$DB`"") `
        -WorkingDirectory $DIR -RedirectStandardError $ERRLOG | Out-Null
} catch {
    $startError = $_.Exception.Message
}
Pop-Location
if ($startError) {
    Show-Fail "WiFi 分析台启动失败" (
        "无法启动分析台：`n" + $startError +
        "`n`nPython: $PY`n脚本: $SCRIPT")
    exit 1
}
Write-LaunchLog "START $SCRIPT"

# 5. 启动后确认进程仍在运行，异常退出时把 stderr 关键信息反馈给用户
Start-Sleep -Seconds 3
$alive = Get-AnalyzerProcess
if ($alive.Count -eq 0) {
    $detail = ""
    foreach ($log in @($ERRLOG, (Join-Path $env:TEMP "wifi_analyzer_fault.log"))) {
        if (Test-Path $log) {
            $tail = Get-Content $log -Tail 12 -ErrorAction SilentlyContinue
            if ($tail) {
                $detail += "`n`n错误输出（$log）：`n" + ($tail -join "`n")
            }
        }
    }
    Show-Fail "WiFi 分析台启动失败" (
        "分析台进程未能保持运行，可能原因：Python 依赖缺失、数据库被占用或脚本报错。" + $detail)
    exit 1
}
$pids = ($alive | ForEach-Object { $_.ProcessId }) -join ", "
Write-Host ""
Write-Host "[完成] 分析台已运行（PID $pids），可关闭本窗口。" -ForegroundColor Green
Write-Host "       崩溃日志: $env:TEMP\wifi_analyzer_fault.log" -ForegroundColor DarkGray
Write-Host "       启动日志: $LAUNCHLOG" -ForegroundColor DarkGray
Start-Sleep -Seconds 2
