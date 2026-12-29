# 组件健康 / 生效判定 / XSS 的测试驱动。
# PHP 进程在本机不能写文件，所以夹具由 PowerShell 写、PHP 只读断言。
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$php = 'D:\DeepSeek harness\workspace\xiaozou123站点文章写作——插件开发\php\php.exe'
$base = Join-Path $root 'tests\.test-health'
$state = Join-Path $base 'state'

function Reset-Fixtures {
    if (Test-Path $base) { Remove-Item $base -Recurse -Force }
    New-Item -ItemType Directory -Path $state -Force | Out-Null
    $enc = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText((Join-Path $base 'admin.json'), '{"bans":[]}', $enc)
    [System.IO.File]::WriteAllText((Join-Path $base 'manual.txt'), '', $enc)
    [System.IO.File]::WriteAllText((Join-Path $base 'deny.conf'), '', $enc)
}

function Set-File($name, $content) {
    $p = Join-Path $base $name
    $d = Split-Path -Parent $p
    if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [System.IO.File]::WriteAllText($p, $content, (New-Object System.Text.UTF8Encoding $false))
}

function Set-Now($name, $ageSec) {
    $p = Join-Path $base $name
    $d = Split-Path -Parent $p
    if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    if (!(Test-Path $p)) { [System.IO.File]::WriteAllText($p, '{}', (New-Object System.Text.UTF8Encoding $false)) }
    (Get-Item $p).LastWriteTime = (Get-Date).AddSeconds(-$ageSec)
}

$totalFail = 0

function Run-Phase($name, [scriptblock]$setup) {
    Write-Host ""
    Write-Host ("-" * 60) -ForegroundColor DarkGray
    Reset-Fixtures
    & $setup
    & $php (Join-Path $root 'tests\test_health.php') $name
    if ($LASTEXITCODE -ne 0) { $script:totalFail++ }
}

# ---------------------------------------------------------------- fresh
Run-Phase 'fresh' { }

# ------------------------------------------------------------- healthy
Run-Phase 'healthy' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'status.json' '{"jails":[],"total_banned":0}'
    Set-Now 'status.json' 60
    Set-File 'deny.conf' "deny 203.0.113.5/32;`n"
    Set-File 'admin.json' '{"bans":[{"ip":"203.0.113.5","reason":"x"}]}'
    Set-File 'state/export.json' '{"ok":true,"error":"","entries":1,"at":0}'
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/www/server/panel/vhost/nginx/x.conf","http_level":true}'
    # 把 export.json 的 at 改成当前时间
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $now + '}')
}

# ------------------------------------------------------------ noinclude
Run-Phase 'noinclude' {    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'deny.conf' "deny 203.0.113.5/32;`n"
    Set-File 'state/nginx.json' '{"include_found":false,"hint":"未在 nginx 配置中找到 include，请手工在 server 块内加：include /www/server/sentinel/deny.conf;"}'
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $now + '}')
}

# ----------------------------------------------------------- exportfail
Run-Phase 'exportfail' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":false,"error":"nginx -t 失败，已回滚到上一版","entries":0,"at":' + $now + '}')
}

# ---------------------------------------------------------- exportstale
Run-Phase 'exportstale' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
    $old = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 3600
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $old + '}')
}

# --------------------------------------------------------- collectstale
Run-Phase 'collectstale' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 3600
    Set-File 'status.json' '{"jails":[],"total_banned":0}'
    Set-Now 'status.json' 60
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $now + '}')
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
}

# ---------------------------------------------------------------- drift
Run-Phase 'drift' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'admin.json' '{"bans":[{"ip":"203.0.113.5","reason":"a"},{"ip":"198.51.100.9","reason":"b"}]}'
    Set-File 'deny.conf' "deny 203.0.113.5/32;`n"
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $now + '}')
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
}

# ---------------------------------------------------------- activeflags
Run-Phase 'activeflags' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'admin.json' '{"bans":[
        {"ip":"2001:db8::1","reason":"v6"},
        {"ip":"1.2.3.4/24","reason":"cidr"},
        {"ip":"9.9.9.9","reason":"plain"},
        {"ip":"10.9.9.9","reason":"covered"}
    ]}'
    Set-File 'manual.txt' ''
    # deny.conf：IPv6 单地址、规范化后的网段、覆盖单地址的宽网段，外加一条无来源条目
    Set-File 'deny.conf' "deny 10.0.0.0/8;`ndeny 172.16.5.5/32;`ndeny 2001:db8::1/128;`ndeny 1.2.3.0/24;`n"
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":4,"at":' + $now + '}')
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
}

# --------------------------------------------------------- nginx server 级
Run-Phase 'serveronly' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'status.json' '{"jails":[],"total_banned":0}'
    Set-Now 'status.json' 60
    Set-File 'deny.conf' "deny 203.0.113.5/32;`n"
    Set-File 'admin.json' '{"bans":[{"ip":"203.0.113.5","reason":"x"}]}'
    # http_level 缺失 = 只接在某个 server 块里
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/www/server/panel/vhost/nginx/extension/wordpress.local/90-sentinel.conf"}'
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $now + '}')
}

# ------------------------------------------------------------- 腾讯云告警
Run-Phase 'cloud' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'deny.conf' "deny 198.51.100.99/32;`n"
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":1,"at":' + $now + '}')
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
    Set-File 'cloud.json' ('{"updated_at":' + $now + ',"updated_human":"2026-11-30 13:40:00","source":"import:x.xlsx","keep_days":90,"events":[' +
        '{"ip":"203.0.113.77","count":359,"first":"2026-10-13 08:00:00","last":"2026-11-11 06:00:00","ports":["80","8090"],"vulns":["Laravel"],"location":"美国","type":"尝试攻击"},' +
        '{"ip":"198.51.100.99","count":12,"first":"2026-11-01 00:00:00","last":"2026-11-02 00:00:00","ports":["80"],"vulns":[],"location":"新加坡","type":"尝试攻击"},' +
        '{"ip":"192.0.2.77","count":5,"first":"2026-11-03 00:00:00","last":"2026-11-03 05:00:00","ports":["443"],"vulns":[],"location":"未知","type":"尝试攻击"}' +
        ']}')
}

# --------------------------------------------------------- 没有 cloud.json
Run-Phase 'cloudmissing' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'status.json' '{"jails":[],"total_banned":0}'
    Set-Now 'status.json' 60
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":0,"at":' + $now + '}')
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
}

# ------------------------------------------------------- cloud.json 过期
Run-Phase 'cloudstale' {
    Set-File 'stats.json' '{"today":{},"trend":[]}'
    Set-Now 'stats.json' 60
    Set-File 'status.json' '{"jails":[],"total_banned":0}'
    Set-Now 'status.json' 60
    $old = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 90000
    Set-File 'state/export.json' ('{"ok":true,"error":"","entries":0,"at":' + $old + '}')
    Set-File 'state/nginx.json' '{"include_found":true,"site_conf":"/x.conf","http_level":true}'
    Set-File 'cloud.json' ('{"updated_at":' + $old + ',"updated_human":"2026-11-29 00:00:00","source":"import:x.xlsx","keep_days":90,' +
        '"events":[{"ip":"203.0.113.77","count":3,"first":"2026-11-01 00:00:00","last":"2026-11-01 01:00:00","ports":["80"],"vulns":[],"location":"","type":""}]}')
}

# ------------------------------------------------------------------ xss
Run-Phase 'xss' { }
# 清理
if (Test-Path $base) { Remove-Item $base -Recurse -Force }

Write-Host ""
Write-Host ("=" * 60) -ForegroundColor DarkGray
if ($totalFail -eq 0) {
    Write-Host "全部通过" -ForegroundColor Green
    exit 0
} else {
    Write-Host "$totalFail 个 phase 有失败" -ForegroundColor Red
    exit 1
}
