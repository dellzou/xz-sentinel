#!/usr/bin/env bash
#
# XZ Sentinel - denylist 导出
#
# 输入合并成 nginx 可 include 的 deny.conf，内容有变化才 reload：
#   manual.txt    SSH 手工维护（root 写，一行一个 IP/CIDR）
#   admin.json    后台插件录入（www 可写）
#   cloud.json    腾讯云主机安全的告警（cloud.py 产出，root 写）
#   web-cloud.json 网页后台导入的腾讯云导出文件（www 写，导入即自动下发）
#   unban-ignore.json 后台点「解除」写入的豁免名单（www 写，最高优先级跳过）
#
# v0.6.0 起不再读 pending.json。原先是本机日志分析自己判 404 洪水再自动封，
# 现在检测统一交给腾讯云，本机只负责落地——两套判据并行只会互相打脸。
#
# 安全约束：admin.json 由 www 用户写入，等同提权入口。
#           每条都必须过 ipaddress 校验，非法内容直接丢弃，不做"尽力修复"。
#
# 每次执行都会把运行结果写进 state/export.json，供插件"组件健康"面板读取。
# 注意：这个文件由 root 写、www 只读，插件不会因为读不到就误报"没跑"。
#
# 回滚：: > deny.conf && systemctl reload nginx
# 停用：systemctl disable --now xz-sentinel-export.timer

set -euo pipefail

BASE=${XZ_SENTINEL_BASE:-/www/server/sentinel}
DENY="$BASE/deny.conf"
PREV="$BASE/deny.prev"
STATE="$BASE/state"
LOG=${XZ_SENTINEL_LOG:-/var/log/xz-sentinel.log}
# install.sh 会把下面这行替换成探测到的绝对路径；systemd 的 PATH 里没有宝塔的 nginx
NGINX_BIN=${XZ_NGINX_BIN:-@NGINX_BIN@}

log() { printf "%s %s\n" "$(date +"%F %T")" "$*" >> "$LOG" 2>/dev/null || true; }

# python 解释器：优先用 install.sh 写进来的，其次自己探测。
# 有的系统只有 python 没有 python3，或者 python3 是个 Microsoft Store 的桩，
# 而名单合并全靠它——这里找不对，整条下发链路就断。
PY=${XZ_PYTHON:-}
if [ -z "$PY" ] || [ ! -x "$PY" ]; then
    for c in python3 python; do
        p=$(command -v "$c" 2>/dev/null || true)
        if [ -n "$p" ] && "$p" -c 'import ipaddress' >/dev/null 2>&1; then
            PY=$p
            break
        fi
    done
fi
[ -n "$PY" ] || { log "ERROR 找不到可用的 python（需要 3.x）"; exit 1; }

# 把本次执行结果落盘给插件看。参数：ok|fail 错误描述 条目数
report() {
    local status=$1 err=$2 entries=$3
    [ -d "$STATE" ] || return 0
    local tmp="$STATE/.export.$$"
    "$PY" - "$tmp" "$status" "$err" "$entries" "$DENY" 2>/dev/null <<'PY' || return 0
import json, os, sys, time
path, status, err, entries, deny = sys.argv[1:6]
data = {
    "ok": status == "ok",
    "error": err,
    "entries": int(entries) if entries.isdigit() else 0,
    "at": int(time.time()),
    "at_human": time.strftime("%Y-%m-%d %H:%M:%S"),
}
try:
    data["deny_mtime"] = int(os.path.getmtime(deny))
except OSError:
    data["deny_mtime"] = 0
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False)
PY
    if [ -f "$tmp" ]; then
        chmod 644 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$STATE/export.json" 2>/dev/null || rm -f "$tmp"
    fi
}

die() {
    # 同时写日志和 stderr：systemd 下靠 journal 看，手工跑时要能直接看见
    log "ERROR $1"
    printf 'xz-sentinel: %s\n' "$1" >&2
    report fail "$1" 0
    exit 1
}

# nginx 探测：install.sh 会把上面那行替换成绝对路径；
# 未显式指定 XZ_NGINX_BIN 且默认路径失效时才回退探测常见位置；
# 显式指定了 XZ_NGINX_BIN 却不可执行时直接报错，绝不悄悄拿别的 nginx 去 reload。
if [ ! -x "$NGINX_BIN" ] && [ -z "${XZ_NGINX_BIN:-}" ]; then
    for c in /www/server/nginx/sbin/nginx /usr/sbin/nginx /usr/bin/nginx /usr/local/nginx/sbin/nginx; do
        if [ -x "$c" ]; then NGINX_BIN=$c; break; fi
    done
fi
if [ ! -x "$NGINX_BIN" ]; then
    die "找不到 nginx 可执行文件（已试 /www/server/nginx/sbin/nginx 等），请设置 XZ_NGINX_BIN"
fi

TMP=$(mktemp "$BASE/.deny.XXXXXX") || die "mktemp failed"
trap 'rm -f "$TMP"' EXIT

# 关键：python 失败必须中断。旧版没有 -e 也不检查退出码，磁盘满或 python 报错时
# 会拿空文件覆盖 deny.conf，把全部封禁清零，还在日志里写 "OK reloaded, 0 entries"。
"$PY" - "$BASE/manual.txt" "$BASE/admin.json" "$BASE/self.txt" "$BASE/cloud.json" "$BASE/web-cloud.json" "$BASE/unban-ignore.json" > "$TMP" <<'PY' || die "名单合并失败（python 报错或磁盘不可写）"
import sys, json, ipaddress

seen = set()

# 回环/内网/保留地址永不写进 deny.conf。
#
# 这是 127.0.0.1 事故的第二道防线：stats.py 已经不再写任何封禁名单，
# 但 admin.json 是 www 可写的（等同提权入口），万一被人塞进 127.0.0.1、
# 10.0.0.0/8 这种，deny.conf 一写就把自己的内网全封了——比扫描本身危险得多。
# 所以在这里再拦一次，任何输入源都逃不掉。
#
# 例外：manual.txt 是 root 手工维护的，允许它封内网（自有判断权）；
# 下面用 allow_private 参数区分。
RESERVED_V4 = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]
RESERVED_V6 = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


def is_reserved(net):
    for r in (RESERVED_V4 if net.version == 4 else RESERVED_V6):
        if net.subnet_of(r):
            return True
    return False


# 自己登记的白名单（self.txt 与 wp-config 的 XZ_SELF_IPS 同源，
# 但 export.sh 读不到 wp-config，self.txt 是唯一入口）
self_nets = []
try:
    with open(sys.argv[3], encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                self_nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                pass
except (FileNotFoundError, IndexError):
    pass


def hits_self(net):
    for s in self_nets:
        if net.version != s.version:
            continue
        if net.subnet_of(s) or s.subnet_of(net):
            return True
    return False


ignore_nets = []
try:
    with open(sys.argv[6], encoding="utf-8") as f:
        raw_ig = json.load(f)
    items_ig = raw_ig.get("bans", []) if isinstance(raw_ig, dict) else raw_ig
    if isinstance(items_ig, list):
        for it in items_ig:
            s = str(it.get("ip", "") if isinstance(it, dict) else it or "").strip()
            if not s:
                continue
            try:
                ignore_nets.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                pass
except (FileNotFoundError, json.JSONDecodeError, IndexError):
    pass


def hits_ignore(net):
    for s in ignore_nets:
        if net.version != s.version:
            continue
        if net.subnet_of(s) or s.subnet_of(net):
            return True
    return False


def emit(raw, allow_private=False, honor_ignore=True):
    s = str(raw).strip()
    if not s or s.startswith("#"):
        return
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return
    if net.version == 4 and net.prefixlen < 8:
        return
    if net.version == 6 and net.prefixlen < 32:
        return
    if not allow_private and is_reserved(net):
        print("skip reserved: %s" % net, file=sys.stderr)
        return
    if not allow_private and hits_self(net):
        print("skip self-owned: %s" % net, file=sys.stderr)
        return
    if honor_ignore and hits_ignore(net):
        print("skip user-ignored: %s" % net, file=sys.stderr)
        return
    key = str(net)
    if key in seen:
        return
    seen.add(key)
    print("deny " + key + ";")

# 1) SSH 手工列表：一行一个，允许 # 注释
#    root 亲自维护，允许封内网（比如手工屏蔽某个内网扫描源）
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        for line in f:
            emit(line.split("#", 1)[0], allow_private=True, honor_ignore=False)
except FileNotFoundError:
    pass

# 2) 后台录入：{"bans": [{"ip": "...", ...}]}
#    www 可写，按提权入口对待，保留地址一律丢弃
try:
    with open(sys.argv[2], encoding="utf-8") as f:
        d = json.load(f)
    for it in (d.get("bans", []) if isinstance(d, dict) else d):
        emit(it.get("ip", "") if isinstance(it, dict) else it)
except (FileNotFoundError, json.JSONDecodeError):
    pass

# 3) 腾讯云主机安全的告警（cloud.py 产出）
#    这是"检测在腾讯云、封禁在本机"的交接点：腾讯云只报不封，这里把它报过的
#    IP 落到 deny.conf 里。结构 {"events": [{"ip": "...", "count": n, ...}]}。
#
#    v0.6.0 起这里是唯一的自动来源。原先还有第四路 pending.json（本机 404
#    洪水自动封禁），已撤掉——检测分工给了腾讯云，本机再自己判一遍只会
#    产生两套不一致的结论。历史 pending.json 条目已迁移进 manual.txt。
#
#    cloud.json 是 root 写的（定时器以 root 跑 cloud.py），但为稳妥仍走
#    非 allow_private 路径——万一有人改了权限，也不会把内网写进去。
try:
    with open(sys.argv[4], encoding="utf-8") as f:
        d = json.load(f)
    evs = d.get("events", []) if isinstance(d, dict) else d
    for it in evs:
        emit(it.get("ip", "") if isinstance(it, dict) else it)
except (FileNotFoundError, json.JSONDecodeError, IndexError):
    pass

# 4) 网页后台导入的腾讯云导出文件（web-cloud.json，www 就地写）
try:
    with open(sys.argv[5], encoding="utf-8") as f:
        dw = json.load(f)
    if isinstance(dw, dict):
        witems = dw.get("events") or dw.get("records") or []
    else:
        witems = dw if isinstance(dw, list) else []
    for it in witems:
        emit(it.get("ip", "") if isinstance(it, dict) else it)
except (FileNotFoundError, json.JSONDecodeError, IndexError):
    pass

PY

sync_scope() {
    if [ -f "$BASE/scope.sh" ]; then
        XZ_SENTINEL_BASE="$BASE" XZ_SENTINEL_LOG="$LOG" bash "$BASE/scope.sh" >/dev/null 2>&1 || true
    fi
}

sort -o "$TMP" "$TMP"

COUNT=$(grep -c "^deny" "$TMP" || true)
COUNT=${COUNT:-0}

# 兜底：合并出 0 条、但 admin.json 里明明写着 ip，说明这次合并异常（多半是格式坏了
# 或 python 半途出错），宁可不动已有封禁也不要把它们清零。
if [ "$COUNT" -eq 0 ] && [ -s "$BASE/admin.json" ]; then
    if grep -q '"ip"' "$BASE/admin.json" 2>/dev/null; then
        die "合并结果为 0 条但 admin.json 非空，拒绝覆盖 deny.conf（疑似合并异常）"
    fi
fi

if [ -f "$DENY" ] && cmp -s "$TMP" "$DENY"; then
    report ok "" "$COUNT"
    sync_scope
    exit 0
fi

# 安装到目标位置。root 下用 install 顺便定属主；非 root（本地调试、
# 或有人手工以普通用户跑）退化成 cp，别因为改不了属主就整条链路断掉。
put() {
    if [ "$(id -u)" = "0" ]; then
        install -m 644 -o root -g root "$1" "$2"
    else
        cp -f "$1" "$2" && chmod 644 "$2"
    fi
}

[ -f "$DENY" ] && cp -p "$DENY" "$PREV" 2>/dev/null || true

put "$TMP" "$DENY" || die "写入 deny.conf 失败"

if ! "$NGINX_BIN" -t -q 2>>"$LOG"; then
    if [ -f "$PREV" ]; then
        put "$PREV" "$DENY" || true
        die "nginx -t 失败，已回滚到上一版"
    fi
    : > "$DENY"
    die "nginx -t 失败且无历史版本，已清空 deny.conf"
fi

if "$NGINX_BIN" -s reload 2>>"$LOG"; then
    log "OK reloaded, $COUNT entries"
    report ok "" "$COUNT"
    sync_scope
else
    die "nginx reload 失败"
fi
