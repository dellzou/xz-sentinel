# 封禁状态测试的夹具（PHP 本机只读，由 PowerShell 写）
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$base = Join-Path $root 'tests\.test-banstatus'
$enc = New-Object System.Text.UTF8Encoding $false

if (Test-Path $base) { Remove-Item $base -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $base 'state') -Force | Out-Null

function W($name, $content) {
    $p = Join-Path $base $name
    $d = Split-Path -Parent $p
    if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [System.IO.File]::WriteAllText($p, $content, $enc)
}

# deny.conf：已下发的封禁（含宽网段覆盖、IPv6）
W 'deny.conf' @"
deny 203.0.113.5/32;
deny 10.0.0.0/8;
deny 2001:db8::1/128;
deny 9.9.9.9/32;
"@

# status.json：fail2ban 封禁
W 'status.json' (@{
    generated_at = '2026-11-26T12:00:00+0800'
    total_banned = 2
    jails = @(
        @{ jail = 'sshd'; failed = 0; total_failed = 10; banned = 1; total_banned = 5; ips = @('198.51.100.77') },
        @{ jail = 'xz-scanner'; failed = 0; total_failed = 5; banned = 1; total_banned = 2; ips = @('9.9.9.9') }
    )
} | ConvertTo-Json -Depth 8)

# admin.json：写进去但 deny.conf 里没有 -> 待下发
W 'admin.json' '{"bans":[{"ip":"192.0.2.10","reason":"test","added_at":"2026-11-26 12:00:00"}]}'
W 'manual.txt' '192.0.2.77'

$php = $env:PHP
if (-not $php) {
    $c = Get-Command php -ErrorAction SilentlyContinue
    if ($c) { $php = $c.Source }
}
if (-not $php) {
    Write-Host "找不到 php，跳过封禁状态测试" -ForegroundColor Yellow
    exit 77
}

& $php (Join-Path $root 'tests\test_banstatus.php') mixed
$code = $LASTEXITCODE
if (Test-Path $base) { Remove-Item $base -Recurse -Force }
exit $code
