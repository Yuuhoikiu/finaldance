# WiFi 分析台启动脚本
# 用法: 双击 start_analyzer.bat 或运行  powershell -NoProfile -ExecutionPolicy Bypass -File start_analyzer.ps1

$ErrorActionPreference = "Stop"

$PY = "C:\Espressif\tools\python\v6.0.2\venv\Scripts\python.exe"
$DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$SCRIPT = Join-Path $DIR "wifi_analyzer.py"
$DB = Join-Path $DIR "scans.db"
$SSID = "FinalDance"
$BOARD = "192.168.4.1"

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "   WiFi 分析台  启动器" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""

# 0. 检查 Python
if (-not (Test-Path $PY)) {
    Write-Host "[错误] 未找到 venv Python: $PY" -ForegroundColor Red
    Read-Host "按回车退出"
    exit 1
}

# 1. 检查 WiFi 是否连接开发板热点
$wifi = netsh wlan show interfaces
if ($wifi -match "SSID\s*:\s*$SSID") {
    Write-Host "[WiFi] 已连接到热点 $SSID" -ForegroundColor Green
} else {
    Write-Host "[WiFi] 未检测到 $SSID，尝试连接..." -ForegroundColor Yellow
    netsh wlan connect name=$SSID | Out-Null
    Start-Sleep -Seconds 5
}

# 2. 探测开发板是否就绪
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

# 3. 启动分析台（内置实时同步，同步线程会自动重连）
Push-Location $DIR
try {
    & $PY $SCRIPT --db $DB
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "分析台已退出。" -ForegroundColor DarkGray
Start-Sleep -Seconds 2
