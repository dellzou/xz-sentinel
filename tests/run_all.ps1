# 跑全部测试（Windows PowerShell）。
# 自动探测 PHP / Python；找不到的组会跳过并说明。
$ErrorActionPreference = 'Continue'

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

$php = $env:PHP
if (-not $php) {
    foreach ($c in @('php', "$env:ProgramFiles\php\php.exe")) {
        $x = Get-Command $c -ErrorAction SilentlyContinue
        if ($x) { $php = $x.Source; break }
        if (Test-Path $c) { $php = $c; break }
    }
}

$py = $env:PYTHON
if (-not $py) {
    foreach ($c in @('python', 'python3')) {
        $x = Get-Command $c -ErrorAction SilentlyContinue
        if ($x) { $py = $x.Source; break }
    }
}

$fail = 0
$skip = 0

$env:PYTHONIOENCODING = 'utf-8'
function Run-One($name, $exe, $script, $extra = @()) {
    Write-Host ""
    Write-Host ("== $name ==") -ForegroundColor Cyan
    & $exe $script @extra
    $code = $LASTEXITCODE
    if ($code -eq 77) {
        Write-Host "$name 跳过（缺少依赖）" -ForegroundColor Yellow
        $script:skip++
    } elseif ($code -ne 0) {
        Write-Host "$name 失败" -ForegroundColor Red
        $script:fail++
    } else {
        Write-Host "$name 通过" -ForegroundColor Green
    }
}

if ($php) {
    Run-One 'PHP 纯函数（CIDR / 校验）' $php (Join-Path $root 'tests\test_data.php')
} else {
    Write-Host "`n跳过 PHP 测试：找不到 php" -ForegroundColor Yellow
    $skip++
}

if ($py) {
    Run-One 'stats.py（日志解析与分类）' $py (Join-Path $root 'tests\test_stats.py')
    Run-One 'export.sh（下发与回滚）' $py (Join-Path $root 'tests\test_export.py')
    Run-One 'install.sh（nginx 接入）' $py (Join-Path $root 'tests\test_install_nginx.py')
} else {
    Write-Host "`n跳过 Python 测试：找不到 python" -ForegroundColor Yellow
    $skip++
}

if ($php -and (Test-Path (Join-Path $root 'tests\run_health.ps1'))) {
    Write-Host ""
    Write-Host ("== 组件健康（红绿灯 / 一致性 / XSS） ==") -ForegroundColor Cyan
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tests\run_health.ps1')
    if ($LASTEXITCODE -ne 0) {
        Write-Host "组件健康 失败" -ForegroundColor Red
        $fail++
    } else {
        Write-Host "组件健康 通过" -ForegroundColor Green
    }
}

if ($php -and (Test-Path (Join-Path $root 'tests\run_render.ps1'))) {
    Write-Host ""
    Write-Host ("== 页面渲染（真跑渲染函数） ==") -ForegroundColor Cyan
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tests\run_render.ps1')
    $rc = $LASTEXITCODE
    if ($rc -eq 77) {
        Write-Host "页面渲染 跳过（缺依赖）" -ForegroundColor Yellow
        $skip++
    } elseif ($rc -ne 0) {
        Write-Host "页面渲染 失败" -ForegroundColor Red
        $fail++
    } else {
        Write-Host "页面渲染 通过" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host ("=" * 60) -ForegroundColor DarkGray
if ($fail -eq 0) {
    Write-Host "全部通过（跳过 $skip 组）" -ForegroundColor Green
    exit 0
} else {
    Write-Host "$fail 组失败（跳过 $skip 组）" -ForegroundColor Red
    exit 1
}
