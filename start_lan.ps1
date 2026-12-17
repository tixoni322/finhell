# Запуск Finhell для доступа с телефона по локальной сети.
# Запускать из PowerShell:  .\start_lan.ps1

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$python = Join-Path $root "myvenv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    throw "Не найден myvenv\Scripts\python.exe — запустите скрипт из папки проекта."
}

$webDir = Join-Path $root "mobile\build\web-lan"
$js = Join-Path $webDir "main.dart.js"
if (-not (Test-Path $js)) {
    throw "Не найдена веб-сборка mobile\build\web-lan. Соберите её или обратитесь к разработчику."
}

# Локальный IPv4: сначала домашние сети 192.168.x, затем 10.x/172.x.
# Виртуальные адаптеры (WSL, Hyper-V, VPN, Bluetooth) пропускаем.
$candidates = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        ($_.IPAddress -like "192.168.*" -or
         $_.IPAddress -like "10.*" -or
         ($_.IPAddress -like "172.*" -and [int]($_.IPAddress.Split(".")[1]) -ge 16 -and [int]($_.IPAddress.Split(".")[1]) -le 31)) -and
        $_.IPAddress -notlike "169.254.*" -and
        $_.InterfaceAlias -notmatch "outline|tap|vpn|loopback|wsl|vethernet|hyper-v|virtual|bluetooth"
    }
$ip = $candidates |
    Sort-Object `
        @{ Expression = { if ($_.IPAddress -like "192.168.*") { 0 } elseif ($_.IPAddress -like "10.*") { 1 } else { 2 } } },
        InterfaceIndex |
    Select-Object -First 1 -ExpandProperty IPAddress

if (-not $ip) {
    throw "Не удалось определить локальный IP. Проверьте подключение к Wi-Fi."
}

# В веб-сборке адрес API зашит при сборке — обновляем его под текущий IP.
# CI собирает с портом 8011, локальный прокси слушает 8088.
$utf8 = New-Object System.Text.UTF8Encoding($false)
$text = [System.IO.File]::ReadAllText($js, $utf8)
$patched = [regex]::Replace(
    $text,
    "http://(?:\d{1,3}(?:\.\d{1,3}){3}|localhost):80(?:11|88)",
    "http://${ip}:8088"
)
if ($patched -ne $text) {
    [System.IO.File]::WriteAllText($js, $patched, $utf8)
}

$logDir = Join-Path $env:TEMP "opencode"
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

function Test-PortBusy([int]$port) {
    return [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
}

if (-not (Test-PortBusy 8002)) {
    Start-Process -FilePath $python `
        -ArgumentList "-m", "uvicorn", "DefultCredit.simulator:app", "--host", "0.0.0.0", "--port", "8002", "--no-server-header" `
        -WorkingDirectory $root -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $logDir "finhell_api.log") `
        -RedirectStandardError (Join-Path $logDir "finhell_api.err.log")
    Write-Host "API запущен на порту 8002."
} else {
    Write-Host "API уже слушает порт 8002."
}

if (-not (Test-PortBusy 8088)) {
    Start-Process -FilePath $python `
        -ArgumentList "lan_server.py", "--dir", "mobile\build\web-lan", "--port", "8088", "--proxy-port", "8002" `
        -WorkingDirectory $root -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $logDir "finhell_web.log") `
        -RedirectStandardError (Join-Path $logDir "finhell_web.err.log")
    Write-Host "Веб-сервер запущен на порту 8088."
} else {
    Write-Host "Веб-сервер уже слушает порт 8088."
}

Start-Sleep -Seconds 3
Write-Host ""
Write-Host "Откройте на телефоне: http://${ip}:8088"
Write-Host "Телефон должен быть подключён к той же Wi-Fi сети, что и компьютер."
