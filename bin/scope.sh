#!/usr/bin/env bash
#
# XZ Sentinel 全端口封禁层（root 运行）：ipset + iptables 同步。
#
# 为什么需要它：deny.conf 是 nginx 的访问控制（403），只对「走 nginx 的端口」
# 有效——默认只接了 WordPress 的 80/443（或 http 块），SSH(22)、宝塔面板、
# 以及机器上其他不走 nginx 的端口根本不受 deny.conf 保护。
#
# 本脚本把 export.sh 已经严格校验并写进 deny.conf 的名单灌进 ipset 集合
# `xz-sentinel`，再在 iptables INPUT 链最前面挂一条全协议 DROP：
#     -m set --match-set xz-sentinel src ! -i lo -j DROP
# 这样名单里的来源 IP 对这台机器的所有 TCP/UDP 端口（含 ping 等 ICMP）都被拦在门外。
#
# 两档范围（policy.json 的 scope 字段，默认 all）：
#   all  全端口封禁：nginx deny.conf + iptables/ipset 全协议 DROP
#   web  仅网站端口：只用 nginx deny.conf，摘除 iptables 全端口 DROP 规则
#
# 同步策略：增量 add/del ipset 成员（不做 flush，避免瞬间放空导致漏拦）；
# iptables 规则用 -C 检查、缺失才 -I / -D，全部带 -w 5 等锁，不与 fail2ban 打架。
# 无论成败都写 state/scope.json 供插件健康面板读取；脚本本身退出码恒为 0，
# 不让 iptables 层故障把 nginx deny.conf 的下发链路拖垮。

set -uo pipefail

BASE=${XZ_SENTINEL_BASE:-/www/server/sentinel}
DENY="$BASE/deny.conf"
STATE="$BASE/state"
LOG=${XZ_SENTINEL_LOG:-/var/log/xz-sentinel.log}
SET_NAME="xz-sentinel"

IPT=${XZ_IPTABLES_BIN:-}
if [ -z "$IPT" ] || [ ! -x "$IPT" ]; then
    IPT=$(command -v iptables 2>/dev/null || true)
fi
if [ -z "$IPT" ] || [ ! -x "$IPT" ]; then
    for c in /usr/sbin/iptables /sbin/iptables /usr/local/sbin/iptables; do
        if [ -x "$c" ]; then IPT=$c; break; fi
    done
fi

IPSET=${XZ_IPSET_BIN:-}
if [ -z "$IPSET" ] || [ ! -x "$IPSET" ]; then
    IPSET=$(command -v ipset 2>/dev/null || true)
fi
if [ -z "$IPSET" ] || [ ! -x "$IPSET" ]; then
    for c in /usr/sbin/ipset /sbin/ipset; do
        if [ -x "$c" ]; then IPSET=$c; break; fi
    done
fi

log() { printf "%s %s\n" "$(date +"%F %T")" "$*" >> "$LOG" 2>/dev/null || true; }

MODE=all
if [ -r "$BASE/policy.json" ]; then
    m=$(sed -n 's/.*"scope"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$BASE/policy.json" | head -n 1)
    if [ "$m" = "web" ] || [ "$m" = "all" ]; then
        MODE=$m
    fi
fi

write_state() {
    # 参数：ok(true|false) error 字符串 iptables_rule(true|false) 集合条数
    [ -d "$STATE" ] || return 0
    local okv=$1 err=$2 rule=$3 n=$4
    local tmp="$STATE/.scope.$$"
    cat > "$tmp" <<EOF
{"ok":$okv,"error":"$err","mode":"$MODE","iptables_rule":$rule,"set_entries":$n,"applied_at":$(date +%s),"applied_human":"$(date '+%Y-%m-%d %H:%M:%S')"}
EOF
    chmod 644 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$STATE/scope.json" 2>/dev/null || rm -f "$tmp"
}

RULE_ARGS=(-m set --match-set "$SET_NAME" src ! -i lo -j DROP)

# 摘规则辅助（web 模式、或 iptables 不可用时清理残留）
remove_full_rule() {
    [ -n "$IPT" ] && [ -x "$IPT" ] || return 0
    while "$IPT" -w 5 -C INPUT "${RULE_ARGS[@]}" 2>/dev/null; do
        "$IPT" -w 5 -D INPUT "${RULE_ARGS[@]}" 2>/dev/null || break
    done
}

if [ -z "$IPT" ] || [ -z "$IPSET" ]; then
    write_state false "服务器未安装 iptables 或 ipset（无法做全端口封禁，已退回 nginx 层）" false 0
    log "SCOPE warn: iptables/ipset missing (ipt=$IPT ipset=$IPSET)"
    exit 0
fi

# 解析 deny.conf 里的 deny <cidr>; 生成规范化纯网络列表
WANT=$(mktemp) || exit 0
trap 'rm -f "$WANT" "$WANT.cur"' EXIT

PY=$(command -v python3 || command -v python || true)
if [ -n "$PY" ] && [ -f "$DENY" ]; then
    "$PY" - "$DENY" "$WANT" <<'PY' 2>/dev/null || true
import ipaddress, sys
out = set()
with open(sys.argv[1], encoding="utf-8", errors="ignore") as f:
    for line in f:
        line = line.strip()
        if line.startswith("deny ") and line.endswith(";"):
            s = line[4:-1].strip()
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                continue
            # 纵深防御：即使 deny.conf 被手工写入 127.x，也绝不把回环灌进全端口 DROP 的 ipset
            if net.is_loopback:
                continue
            out.add(str(net))
with open(sys.argv[2], "w", encoding="utf-8") as f:
    for s in sorted(out):
        f.write(s + "\n")
PY
else
    : > "$WANT"
fi

# 建集合（不存在才建，已存在不动参数）
"$IPSET" create "$SET_NAME" hash:net -exist 2>>"$LOG" || {
    write_state false "ipset 创建集合 $SET_NAME 失败" false 0
    exit 0
}

# 当前集合成员 → 规范化格式（ipset list -o save 输出的是 add xz-sentinel <entry>）
: > "$WANT.cur"
"$IPSET" list "$SET_NAME" -o save 2>/dev/null | while read -r op setname entry rest; do
    if [ "$op" = "add" ] && [ "$setname" = "$SET_NAME" ] && [ -n "${entry:-}" ]; then
        echo "$entry"
    fi
done >> "$WANT.cur"

# 增量同步：先删多余的，再补缺的
while read -r cur; do
    [ -z "$cur" ] && continue
    if ! grep -Fxq "$cur" "$WANT"; then
        "$IPSET" del "$SET_NAME" "$cur" -exist 2>>"$LOG" || true
    fi
done < "$WANT.cur"

while read -r want; do
    [ -z "$want" ] && continue
    if ! grep -Fxq "$want" "$WANT.cur"; then
        "$IPSET" add "$SET_NAME" "$want" -exist 2>>"$LOG" || true
    fi
done < "$WANT"

# 统计集合当前条数（ipset list 输出的 entries 行之外，用 save 行数最准）
N=$(wc -l < "$WANT" | tr -d ' ')
N=${N:-0}

if [ "$MODE" = "web" ]; then
    remove_full_rule
    write_state true "" false "$N"
    log "SCOPE ok mode=web ipset=$N entries (iptables full-port rule removed)"
    exit 0
fi

# mode=all：确保全端口 DROP 规则在 INPUT 链最前面
remove_full_rule
if "$IPT" -w 5 -I INPUT 1 "${RULE_ARGS[@]}" 2>>"$LOG"; then
    write_state true "" true "$N"
    log "SCOPE ok mode=all ipset=$N entries iptables DROP active"
else
    write_state false "iptables 写入 INPUT 规则失败（检查 xtables 锁或权限）" false "$N"
    log "SCOPE fail: iptables -I failed"
fi

exit 0
