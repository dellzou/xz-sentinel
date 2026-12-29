#!/usr/bin/env bash
#
# 跑全部测试。Linux / macOS / WSL / Git Bash 可用。
# 缺少依赖的项目会跳过并说明，不算失败。

cd "$(dirname "$0")/.." || exit 1

PHP=${PHP:-php}
PY=${PYTHON:-python3}
command -v "$PY" >/dev/null 2>&1 || PY=python

RC=0
SKIP=0

say() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

run() {
    local name=$1; shift
    say "$name"
    if "$@"; then
        printf '\033[32m%s 通过\033[0m\n' "$name"
    else
        printf '\033[31m%s 失败\033[0m\n' "$name"
        RC=1
    fi
}

if command -v "$PHP" >/dev/null 2>&1; then
    run "PHP 纯函数（CIDR / 校验）" "$PHP" tests/test_data.php
else
    say "PHP"; echo "跳过：找不到 $PHP"; SKIP=$((SKIP+1))
fi

if command -v "$PY" >/dev/null 2>&1; then
    run "stats.py（日志解析与分类）" "$PY" tests/test_stats.py
    run "export.sh（下发与回滚）" "$PY" tests/test_export.py
    run "install.sh（nginx 接入）" "$PY" tests/test_install_nginx.py
else
    say "Python"; echo "跳过：找不到 $PY"; SKIP=$((SKIP+1))
fi

if command -v "$PHP" >/dev/null 2>&1; then
    if [ -n "$PS" ] || command -v pwsh >/dev/null 2>&1 || command -v powershell.exe >/dev/null 2>&1; then
        :
    fi
    # 组件健康那组需要外部先写夹具（本机 PHP 只读）
    if [ -x tests/run_health.ps1 ] || [ -f tests/run_health.ps1 ]; then
        if command -v pwsh >/dev/null 2>&1; then
            run "组件健康（红绿灯 / 一致性 / XSS）" pwsh -NoProfile -File tests/run_health.ps1
        else
            say "组件健康"; echo "跳过：需要 pwsh 来写夹具（Windows 下用 tests/run_all.ps1）"
            SKIP=$((SKIP+1))
        fi
    fi
fi

say "汇总"
if [ "$RC" -eq 0 ]; then
    echo "全部通过（跳过 $SKIP 组）"
else
    echo "有失败用例（跳过 $SKIP 组）"
fi
exit "$RC"
