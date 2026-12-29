# 渲染冒烟测试的夹具准备（PHP 本机只读，由 PowerShell 写文件）
param(
    [string]$PhpPath = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$base = Join-Path $root 'tests\.test-render'
$enc = New-Object System.Text.UTF8Encoding $false

if (Test-Path $base) { Remove-Item $base -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $base 'state') -Force | Out-Null

function W($name, $content) {
    $p = Join-Path $base $name
    $d = Split-Path -Parent $p
    if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [System.IO.File]::WriteAllText($p, $content, $enc)
}

$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

# stats.json：带一个用恶意 UA 的攻击来源，验证 XSS 转义
$stats = @{
    generated_at = '2026-11-26T11:00:00+0800'
    log_size = 123456
    today = @{
        date = (Get-Date -Format 'yyyy-MM-dd')
        requests = 1000
        attacks = 42
        cats = @{ scanner = 20; injection = 8; login = 10; enumerate = 4 }
        hours = @(0,0,0,0,0,0,0,1,2,5,8,6,4,3,2,2,1,1,0,0,0,0,0,0)
        status = @{ '200' = 700; '404' = 250; '403' = 30; '429' = 20 }
        throttled = 20
        ips = @(
            @{ ip = '198.51.100.7'; n = 12; cats = @('scanner','injection'); first = '01:22:33'; last = '09:44:12'; ua = '</script><img src=x onerror=alert(1)>' },
            @{ ip = '203.0.113.9'; n = 8; cats = @('login'); first = '03:10:00'; last = '10:01:00'; ua = 'sqlmap/1.7' }
        )
        suspects = @(
            @{ ip = '192.0.2.55'; n = 250; s404 = 240; s403 = 10; cats = @('scan404') }
        )
    }
    trend = @(
        @{ date = '2026-11-20'; requests = 900; attacks = 30 }
        @{ date = '2026-11-21'; requests = 950; attacks = 35 }
        @{ date = '2026-11-22'; requests = 1000; attacks = 42 }
    )
}
W 'stats.json' ($stats | ConvertTo-Json -Depth 10)

# status.json
W 'status.json' (@{
    generated_at = '2026-11-26T11:00:00+0800'
    total_banned = 3
    jails = @(
        @{ jail = 'sshd'; failed = 2; total_failed = 100; banned = 2; total_banned = 50; ips = @('1.2.3.4','5.6.7.8') },
        @{ jail = 'xz-scanner'; failed = 1; total_failed = 20; banned = 1; total_banned = 5; ips = @('9.9.9.9') }
    )
} | ConvertTo-Json -Depth 10)

# 黑名单：混合来源
W 'admin.json' (@{
    bans = @(
        @{ ip = '203.0.113.5'; reason = '手动封禁'; added_at = '2026-11-26 10:00:00' },
        @{ ip = '2001:db8::1'; reason = 'IPv6 测试'; added_at = '2026-11-26 10:05:00' }
    )
} | ConvertTo-Json -Depth 6)
W 'manual.txt' "# 手工`n198.51.100.99`n"
W 'deny.conf' "deny 198.51.100.99/32;`ndeny 2001:db8::1/128;`ndeny 172.16.5.5/32;`n"
W 'pending.json' '[]'

# 腾讯云告警：3 个来源 IP，其中一个不在 deny.conf 里 → 验证「未落地」提示
W 'cloud.json' (@{
    updated_at = $now
    updated_human = '2026-11-30 13:40:00'
    source = 'import:net-attack.xlsx'
    keep_days = 90
    events = @(
        @{ ip = '203.0.113.77'; count = 359; first = '2026-10-13 08:00:00'; last = '2026-11-11 06:00:00';
           ports = @('80','8090'); vulns = @('Laravel framework信息泄露漏洞(CVE-2017-16894)');
           location = '美国'; type = '尝试攻击' },
        @{ ip = '198.51.100.99'; count = 12; first = '2026-11-01 00:00:00'; last = '2026-11-02 00:00:00';
           ports = @('80'); vulns = @('PHP CGI RCE(CVE-2024-4577)'); location = '新加坡'; type = '尝试攻击' },
        @{ ip = '192.0.2.77'; count = 5; first = '2026-11-03 00:00:00'; last = '2026-11-03 05:00:00';
           ports = @('443'); vulns = @(); location = '未知'; type = '尝试攻击' }
    )
} | ConvertTo-Json -Depth 10)

# 组件状态：故意让 nginx 未接入 + 采集偏旧
W 'state\export.json' ('{"ok":true,"error":"","entries":3,"at":' + $now + '}')
W 'state\nginx.json' '{"include_found":false,"hint":"未在 nginx 配置中找到 include，请手工在 server 块内加：include /www/server/sentinel/deny.conf;"}'
W 'state\cursor.json' '{}'
W 'state\daily.json' '{}'
(Get-Item (Join-Path $base 'stats.json')).LastWriteTime = (Get-Date).AddMinutes(-3)

# 跑测试
$php = $PhpPath
if (-not $php) {
    $php = $env:PHP
}
if (-not $php) {
    $c = Get-Command php -ErrorAction SilentlyContinue
    if ($c) { $php = $c.Source }
}
if (-not $php) {
    Write-Host "找不到 php，跳过渲染测试" -ForegroundColor Yellow
    exit 77
}

& $php (Join-Path $root 'tests\test_render.php')
$code = $LASTEXITCODE

# 同一份夹具也给菜单测试用（它只读数据目录，验证注册参数）
if ($code -eq 0) {
    $menuBase = Join-Path $root 'tests\.test-menu'
    if (Test-Path $menuBase) { Remove-Item $menuBase -Recurse -Force }
    New-Item -ItemType Directory -Path (Join-Path $menuBase 'state') -Force | Out-Null
    Write-Host ""
    Write-Host "-- 菜单注册 --" -ForegroundColor Cyan
    & $php (Join-Path $root 'tests\test_menu.php')
    $code = $LASTEXITCODE
    if (Test-Path $menuBase) { Remove-Item $menuBase -Recurse -Force }
}

# 封禁状态列
if ($code -eq 0) {
    Write-Host ""
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tests\run_banstatus.ps1')
    $code = $LASTEXITCODE
}

# 自锁保护
if ($code -eq 0) {
    Write-Host ""
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tests\run_selflock.ps1')
    $code = $LASTEXITCODE
}

if (Test-Path $base) { Remove-Item $base -Recurse -Force }
exit $code
