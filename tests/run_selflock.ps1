# 自锁保护测试的驱动（PHP 本机只读，夹具由 PowerShell 写）
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$base = Join-Path $root 'tests\.test-selflock'
$enc = New-Object System.Text.UTF8Encoding $false

if (Test-Path $base) { Remove-Item $base -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $base 'state') -Force | Out-Null

function W($name, $content) {
    $p = Join-Path $base $name
    $d = Split-Path -Parent $p
    if (!(Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    [System.IO.File]::WriteAllText($p, $content, $enc)
}

# 自身 IP 白名单
W 'self.txt' @"
# 自己的 IP（一行一个，支持 CIDR）
203.0.113.9
198.51.100.0/24
2001:db8::5
# 1.2.3.4   注释掉的不算
"@
W 'admin.json' '{"bans":[]}'
W 'manual.txt' ''
W 'deny.conf' ''
W 'pending.json' '[]'

$php = $env:PHP
if (-not $php) {
    $c = Get-Command php -ErrorAction SilentlyContinue
    if ($c) { $php = $c.Source }
}
if (-not $php) {
    Write-Host "找不到 php，跳过自锁测试" -ForegroundColor Yellow
    exit 77
}

$totalFail = 0
foreach ($phase in @('clientip', 'selfips', 'danger')) {
    & $php (Join-Path $root 'tests\test_selflock.php') $phase
    if ($LASTEXITCODE -ne 0) { $totalFail++ }
    Write-Host ""
}

if (Test-Path $base) { Remove-Item $base -Recurse -Force }
if ($totalFail -eq 0) { exit 0 } else { exit 1 }
