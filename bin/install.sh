#!/usr/bin/env bash
#
# XZ Sentinel 服务器侧安装 / 更新（幂等，可重复执行）
#
# 用法（在解压后的插件目录里）：
#   sudo bash bin/install.sh
#
# 做六件事：
#   1. 建 /www/server/sentinel 及数据文件，设对权限
#   2. 把 export.sh / stats.py / status.py 装到该目录，并把 nginx 绝对路径写死进 export.sh
#   3. 检测站点 nginx 配置是否 include 了 deny.conf；没有就补上（带备份 + nginx -t 校验 + 回滚）
#   4. 建 systemd unit：export 每 60s，collect（stats+status）每 300s
#   5. 立即跑一次采集与导出，让看板马上有数据、有状态
#   6. 把接入检测结果写进 state/nginx.json，看板据此判断"已生效"到底是不是真的
#
# 不做：部署插件本体（那是 deploy.sh 的事）、激活插件（wp plugin activate）。
#
# 可选环境变量：
#   XZ_SENTINEL_BASE  数据目录，默认 /www/server/sentinel
#   PHP_USER          PHP-FPM 运行用户，默认 www
#   XZ_SITE_CONF      指定要改的站点配置（不给则按 WordPress 目录自动找）
#   XZ_AUTO_INCLUDE   0 = 只检测不修改 nginx 配置，默认 1

set -euo pipefail

BASE=${XZ_SENTINEL_BASE:-/www/server/sentinel}
SRC="$(cd "$(dirname "$0")/.." && pwd)"
PHP_USER=${PHP_USER:-www}
AUTO_INCLUDE=${XZ_AUTO_INCLUDE:-1}
SITE_CONF=${XZ_SITE_CONF:-}
PYTHON=$(command -v python3 || true)
STATE="$BASE/state"

[ "$(id -u)" -eq 0 ] || { echo "需要 root 权限" >&2; exit 1; }
[ -n "$PYTHON" ] || { echo "找不到 python3" >&2; exit 1; }
[ -f "$SRC/bin/stats.py" ] || { echo "找不到 $SRC/bin/stats.py" >&2; exit 1; }

# 找 nginx：宝塔默认在 /www/server/nginx/sbin/nginx，systemd 的 PATH 里没有它
NGINX=$(command -v nginx || true)
for c in /www/server/nginx/sbin/nginx /usr/sbin/nginx /usr/local/nginx/sbin/nginx; do
    if [ -x "$c" ]; then NGINX=$c; break; fi
done
[ -n "$NGINX" ] && [ -x "$NGINX" ] || { echo "找不到 nginx 可执行文件" >&2; exit 1; }
echo "→ nginx: $NGINX"

echo "→ 目录与脚本"
mkdir -p "$STATE"
mkdir -p "$BASE/cloud-inbox"
chmod 755 "$BASE" "$STATE"
chmod 700 "$BASE/cloud-inbox"
install -m 700 -o root -g root "$SRC/bin/export.sh" "$BASE/export.sh"
install -m 700 -o root -g root "$SRC/bin/stats.py" "$BASE/stats.py"
install -m 700 -o root -g root "$SRC/bin/status.py" "$BASE/status.py"
install -m 700 -o root -g root "$SRC/bin/cloud.py" "$BASE/cloud.py"
install -m 700 -o root -g root "$SRC/bin/scope.sh" "$BASE/scope.sh"

# 把 nginx 绝对路径写进 export.sh，避免 systemd 下 127
sed -i "s|@NGINX_BIN@|$NGINX|g" "$BASE/export.sh"
grep -q '^NGINX_BIN=' "$BASE/export.sh" || { echo "export.sh 缺少 NGINX_BIN，安装包是否完整？" >&2; exit 1; }

echo "→ 数据文件"
[ -f "$BASE/manual.txt" ] || printf '# XZ Sentinel 手工封禁列表\n# 一行一个 IP 或 CIDR，# 之后为注释。\n' > "$BASE/manual.txt"
[ -f "$BASE/deny.conf" ] || : > "$BASE/deny.conf"
[ -f "$BASE/admin.json" ] || printf '{"bans":[]}\n' > "$BASE/admin.json"

# v0.7.0：网页导入暂存、解封豁免名单、封禁范围策略 —— 都是 www 就地写（LOCK_EX），
# 必须由 install.sh 预创建并把属主交给 www（www 对目录本身没有写权限，只能改已有文件）。
[ -f "$BASE/web-cloud.json" ] || printf '{"schema":2,"keep_days":30,"records":[],"events":[],"batches":[],"updated_at":0}\n' > "$BASE/web-cloud.json"
[ -f "$BASE/unban-ignore.json" ] || printf '{"bans":[]}\n' > "$BASE/unban-ignore.json"
[ -f "$BASE/policy.json" ] || printf '{"scope":"all"}\n' > "$BASE/policy.json"

# v0.6.0 迁移：本机不再做自动封禁，pending.json 不再是封禁来源。
# 直接删掉会让那几条已经生效的封禁在下一轮 export 里消失（它们是真实的扫描器），
# 所以先把内容搬进 manual.txt（root 手工名单），再清空 pending.json。
if [ -s "$BASE/pending.json" ]; then
    echo "→ 迁移 pending.json → manual.txt（本机不再自动封禁）"
    "$PYTHON" - "$BASE" <<'PYMIG'
import json, os, sys
base = sys.argv[1]
pend = os.path.join(base, "pending.json")
manual = os.path.join(base, "manual.txt")
try:
    with open(pend, encoding="utf-8") as f:
        items = json.load(f)
except (OSError, ValueError):
    items = []
if not isinstance(items, list):
    items = []
already = ""
try:
    with open(manual, encoding="utf-8") as f:
        already = f.read()
except OSError:
    pass
lines, moved = [], 0
for it in items:
    ip = it.get("ip", "") if isinstance(it, dict) else str(it)
    ip = (ip or "").strip()
    if not ip or ip in already or ip in lines:
        continue
    lines.append(ip)
if lines:
    if already and not already.endswith("\n"):
        already += "\n"
    already += "\n# ---- 以下由 v0.6.0 从 pending.json 迁移（原为本机 404 自动封禁）----\n"
    already += "\n".join(lines) + "\n"
    tmp = manual + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(already)
    os.replace(tmp, manual)
    moved = len(lines)
print("  迁移 %d 条到 manual.txt，pending.json 清空" % moved)
PYMIG
    printf '[]\n' > "$BASE/pending.json"
fi
[ -f "$BASE/pending.json" ] || printf '[]\n' > "$BASE/pending.json"

# 自身 IP 白名单：后台点封禁时若会封到这里，会先弹一次确认。
# 不预填内容——预填错值比空着更危险。管理员自己往里加。
if [ ! -f "$BASE/self.txt" ]; then
    cat > "$BASE/self.txt" <<'EOF'
# 站点主人的 IP，一行一个，支持 CIDR。
# 后台封禁时若命中这里（或与这里重叠），会先弹确认再执行。
# 例：
# 1.2.3.4
# 203.0.113.0/24
# 2001:db8::1
EOF
fi

chown "$PHP_USER":"$PHP_USER" "$BASE/admin.json" "$BASE/pending.json"
chmod 644 "$BASE/admin.json" "$BASE/pending.json" 2>/dev/null || true
chown "$PHP_USER":"$PHP_USER" "$BASE/web-cloud.json" "$BASE/unban-ignore.json" "$BASE/policy.json"
chmod 644 "$BASE/web-cloud.json" "$BASE/unban-ignore.json" "$BASE/policy.json"
chmod 644 "$BASE/manual.txt"
chmod 644 "$BASE/deny.conf"
chmod 644 "$BASE/self.txt"

echo "→ nginx 接入检测"
# 用 SITE_CONF（已在上面赋默认值 ""）。写 $XZ_SITE_CONF 在 set -u 下未设置会直接失败。
python3 - "$BASE" "$SRC" "$NGINX" "$AUTO_INCLUDE" "$STATE" "$SITE_CONF" <<'PY'
import glob, json, os, re, shutil, subprocess, sys, time

base, src, nginx, auto, state = sys.argv[1:6]
site_hint = sys.argv[6] if len(sys.argv) > 6 else ""
auto = auto != "0"
deny = os.path.join(base, "deny.conf")
conf_dirs = ["/www/server/panel/vhost/nginx", "/etc/nginx/conf.d", "/etc/nginx/sites-enabled",
             "/etc/nginx", "/usr/local/nginx/conf", "/usr/local/nginx/conf.d"]

def nginx_test():
    try:
        r = subprocess.run([nginx, "-t"], capture_output=True, text=True, timeout=30)
        return r.returncode == 0, (r.stderr or "").strip()
    except Exception as e:
        return False, str(e)

def reload_nginx():
    try:
        subprocess.run([nginx, "-s", "reload"], capture_output=True, timeout=30)
    except Exception:
        pass

# ---- http 级接入 ----------------------------------------------------------
#
# 为什么优先 http 级：deny.conf 原先只被 wordpress.local.conf 的 server 块
# include，也就是只保护 80/443 上的 WordPress。实测腾讯云的告警里有 14 条
# 打在 8090（测速页）、1 条打在 8444（IP 查询工具）——那些 server 块根本不
# include 我们的名单，IP 写进去也拦不住，"封了"只是面板上好看。
#
# nginx.conf 的 http{} 块末尾有一句 include <vhost 目录>/*.conf;，
# 在那个目录里放一个只含 include deny.conf; 的小文件，deny 就落在 http 级，
# 被所有 server 块继承（80/443/888/8090/8443/8444/39010 全覆盖）。
# 不改宝塔自己的 nginx.conf，升级宝塔也不会被覆盖。

HTTP_CONF_NAME = "05-xz-sentinel-deny.conf"

def find_http_include_dirs(nginx_conf):
    """解析 nginx.conf，找出位于 http{} 内的 include 通配目录。

    宝塔的写法是 `http` 和 `{` 分两行，所以不能一看到 http 就认为进了块，
    要等下一个真正让花括号深度增加的行才算——早期版本在这里判错，
    导致"未找到 http 级 include 目录"，自动接入静默失效。
    """
    try:
        with open(nginx_conf, encoding="utf-8", errors="ignore") as f:
            txt = f.read()
    except OSError:
        return []

    dirs = []
    depth = 0
    http_depth = None
    pending = False

    for raw in txt.splitlines():
        line = raw.split("#", 1)[0]
        if http_depth is None and re.match(r'^\s*http\s*(\{|$)', line):
            pending = True

        before = depth
        depth += line.count("{") - line.count("}")

        if pending and depth > before:
            http_depth = depth
            pending = False

        if http_depth is not None:
            if depth == http_depth:
                m = re.match(r'^\s*include\s+([^;]+);', line)
                if m:
                    g = m.group(1).strip().strip('"\'')
                    if "*" in g:
                        d = os.path.dirname(g)
                        if d and os.path.isdir(d):
                            dirs.append(d)
            elif depth < http_depth:
                http_depth = None

    return dirs

def http_include_ours(d):
    """该目录下是否已有我们的 http 级接入文件，且指向当前 deny.conf。"""
    p = os.path.join(d, HTTP_CONF_NAME)
    if not os.path.isfile(p):
        return False
    try:
        with open(p, encoding="utf-8", errors="ignore") as f:
            return includes_ours(f.read())
    except OSError:
        return False

# 找所有可能 include 我们的配置
candidates = []
for d in conf_dirs:
    if not os.path.isdir(d):
        continue
    for p in sorted(glob.glob(os.path.join(d, "**", "*.conf"), recursive=True)):
        if p.startswith(base):
            continue
        try:
            with open(p, encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except OSError:
            continue
        candidates.append((p, txt))

# 只看"确实指向我们那个文件"的 include，路由 / 前缀之类不算接入。
# 同时接受软链接写法（有些面板会把 deny.conf 链进 conf.d）。
deny_real = os.path.realpath(deny)

def includes_ours(txt):
    for m in re.finditer(r'^\s*include\s+([^;]+);', txt, re.M):
        target = m.group(1).strip().strip('"\'')
        if target == deny or os.path.realpath(target) == deny_real:
            return True
        # 通配符形式：include /www/server/sentinel/*.conf;
        if "*" in target and os.path.dirname(target).rstrip("/") == base.rstrip("/"):
            return True
    return False

found = [(p, t) for p, t in candidates if includes_ours(t)]

def nginx_conf_path():
    """从 nginx -V 里取出 --conf-path，拿不到就用常见路径。"""
    try:
        r = subprocess.run([nginx, "-V"], capture_output=True, text=True, timeout=15)
        m = re.search(r'--conf-path=(\S+)', (r.stderr or "") + (r.stdout or ""))
        if m and os.path.isfile(m.group(1)):
            return m.group(1)
    except Exception:
        pass
    for c in ("/www/server/nginx/conf/nginx.conf", "/etc/nginx/nginx.conf",
              "/usr/local/nginx/conf/nginx.conf"):
        if os.path.isfile(c):
            return c
    return ""

site_conf = ""
include_found = bool(found)
http_included = False
http_conf = ""
hint = ""

# 先看 http 级是否已接（这是全局生效的那种，比 server 级更好）
conf_path = nginx_conf_path()
http_dirs = find_http_include_dirs(conf_path) if conf_path else []
for d in http_dirs:
    if http_include_ours(d):
        http_included = True
        http_conf = os.path.join(d, HTTP_CONF_NAME)
        break

if http_included:
    include_found = True
    site_conf = http_conf
    print("  ✓ deny.conf 已在 http 级接入（全端口生效）：%s" % http_conf)
elif found:
    site_conf = found[0][0]
    print("  ✓ deny.conf 已在 server 级接入：%s" % site_conf)
    print("  ! 仅覆盖该 server 块；建议改到 http 级以覆盖 8090/8444 等端口")

# 想在 http 级接入：有可写的 include 目录、没接、且允许改配置
if auto and not http_included and http_dirs:
    d = http_dirs[0]
    dest = os.path.join(d, HTTP_CONF_NAME)
    print("  ! 尝试 http 级接入：%s" % dest)
    old = None
    if os.path.isfile(dest):
        old = dest + ".xz-bak-" + time.strftime("%Y%m%d%H%M%S")
        shutil.copy2(dest, old)
    try:
        with open(dest, "w", encoding="utf-8") as f:
            f.write("# XZ Sentinel 封禁名单（由 xz-sentinel 自动生成，勿手改）\n"
                    "# 放在 http 级 include 目录，deny 会被所有 server 块继承，\n"
                    "# 覆盖 80/443/888/8090/8443/8444/39010 等全部端口。\n"
                    "include %s;\n" % deny)
        os.chmod(dest, 0o644)
        ok, err = nginx_test()
        if not ok:
            if old:
                shutil.copy2(old, dest)
            else:
                os.remove(dest)
            hint = "http 级接入失败（nginx -t 不通过），已回滚：%s" % err.splitlines()[:1]
            print("  ✗ nginx -t 失败，已回滚\n    " + err.replace("\n", "\n    "))
        else:
            reload_nginx()
            http_included = True
            include_found = True
            http_conf = dest
            site_conf = dest
            hint = ""
            print("  ✓ 已 http 级接入并 reload（8090/8444 等端口一并覆盖）")
            if old:
                os.remove(old)
    except Exception as e:
        try:
            if old:
                shutil.copy2(old, dest)
            elif os.path.isfile(dest):
                os.remove(dest)
        except Exception:
            pass
        hint = "http 级接入失败（%s），请手工在 http 块内加：include %s;" % (e, deny)
        print("  ✗ " + hint)
elif auto and not http_included and not http_dirs:
    print("  ! 未找到 http 级 include 目录，跳过（回退到 server 级）")

# http 级没搞定，再退回 server 级（老逻辑，覆盖单个站点）
if not http_included and not include_found:
    # 挑要改的站点配置：
    #   1) 显式指定了 XZ_SITE_CONF 就用它（最可靠）
    #   2) 含 WordPress 根目录的配置
    #   3) 都没命中就不要瞎改，宁可只报 hint
    target = ""

    if site_hint and os.path.isfile(site_hint):
        target = site_hint
    else:
        # 插件目录往上三层才是 WordPress 根（plugins/xz-sentinel -> plugins -> wp-content -> root）
        src_abs = os.path.abspath(src)
        wp_root = os.path.dirname(os.path.dirname(os.path.dirname(src_abs)))
        scored = []
        for p, t in candidates:
            if not re.search(r'\bserver\s*\{', t):
                continue
            score = 0
            if wp_root and wp_root in t:
                score += 10
            # 宝塔的站点配置一般把站点根写在 root 或 include 里
            if "root " in t and wp_root in t:
                score += 5
            scored.append((score, p))
        scored.sort(key=lambda x: (-x[0], x[1]))
        if scored and scored[0][0] > 0:
            target = scored[0][1]

    if auto and target:
        print("  ! 未接入，尝试写入：%s" % target)
        backup = target + ".xz-bak-" + time.strftime("%Y%m%d%H%M%S")
        shutil.copy2(target, backup)
        try:
            with open(target, encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            # 兼容 `server {` 与 `server\n{` 两种写法（宝塔用后者，
            # 老版本正则只认第一种，所以 wordpress.local.conf 从来没被自动接入过）
            m = re.search(r'(server\s*(?:\n\s*)?\{[^\n]*\n)', txt)
            if not m:
                raise RuntimeError("找不到 server 块起始行")
            insert = m.group(1) + "    # XZ Sentinel 封禁名单（由 xz-sentinel 维护，勿手改）\n    include %s;\n" % deny
            txt = txt[:m.start(1)] + insert + txt[m.end(1):]
            with open(target, "w", encoding="utf-8") as f:
                f.write(txt)
            ok, err = nginx_test()
            if not ok:
                shutil.copy2(backup, target)
                hint = "已尝试接入但 nginx -t 失败，已回滚。请手工在 server 块内加：include %s;" % deny
                print("  ✗ nginx -t 失败，已回滚\n    " + err.replace("\n", "\n    "))
            else:
                reload_nginx()
                include_found = True
                site_conf = target
                hint = ""
                print("  ✓ 已接入并 reload：%s" % target)
                os.remove(backup)
        except Exception as e:
            try:
                shutil.copy2(backup, target)
            except Exception:
                pass
            hint = "自动接入失败（%s），请手工在 server 块内加：include %s;" % (e, deny)
            print("  ✗ " + hint)
    elif not hint:
        hint = "未在 nginx 配置中找到 include，请手工在 http 块内加：include %s;" % deny
        print("  ! " + hint)

data = {
    "include_found": include_found,
    "site_conf": site_conf,
    "http_level": http_included,
    "http_conf": http_conf,
    "hint": hint,
    "nginx_bin": nginx,
    "checked_at": int(time.time()),
}
tmp = os.path.join(state, ".nginx.json.tmp")
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False)
os.chmod(tmp, 0o644)
os.replace(tmp, os.path.join(state, "nginx.json"))
PY

echo "→ systemd units"
cat > /etc/systemd/system/xz-sentinel-export.service <<EOF
[Unit]
Description=XZ Sentinel denylist export
After=nginx.service

[Service]
Type=oneshot
Environment=XZ_SENTINEL_BASE=$BASE
Environment=XZ_NGINX_BIN=$NGINX
ExecStart=$BASE/export.sh
Nice=10
EOF

cat > /etc/systemd/system/xz-sentinel-export.timer <<'EOF'
[Unit]
Description=Run XZ Sentinel denylist export every 60s

[Timer]
OnBootSec=90
OnUnitActiveSec=60
AccuracySec=5s
Unit=xz-sentinel-export.service

[Install]
WantedBy=timers.target
EOF

cat > /etc/systemd/system/xz-sentinel-collect.service <<EOF
[Unit]
Description=XZ Sentinel collect (attack stats + fail2ban status)
After=nginx.service

[Service]
Type=oneshot
TimeoutStartSec=300
Environment=XZ_SENTINEL_BASE=$BASE
Nice=10
ExecStart=$PYTHON $BASE/stats.py
ExecStart=$PYTHON $BASE/status.py
EOF

cat > /etc/systemd/system/xz-sentinel-collect.timer <<'EOF'
[Unit]
Description=Run XZ Sentinel collect every 300s

[Timer]
OnBootSec=120
OnUnitActiveSec=300
AccuracySec=30s
Unit=xz-sentinel-collect.service

[Install]
WantedBy=timers.target
EOF

# 腾讯云告警同步：每 30 分钟一次。
# 有密钥就走 API，没密钥就只处理 cloud-inbox/ 里手工放进来的导出文件——
# 因此这个 timer 在没有密钥的机器上也不算空转，不会报错。
cat > /etc/systemd/system/xz-sentinel-cloud.service <<EOF
[Unit]
Description=XZ Sentinel cloud attack sync (Tencent CWP -> cloud.json)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=600
Environment=XZ_SENTINEL_BASE=$BASE
ExecStart=$PYTHON $BASE/cloud.py --auto
Nice=10
EOF

cat > /etc/systemd/system/xz-sentinel-cloud.timer <<'EOF'
[Unit]
Description=Run XZ Sentinel cloud attack sync every 30min

[Timer]
OnBootSec=180
OnUnitActiveSec=1800
AccuracySec=60s
Unit=xz-sentinel-cloud.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now xz-sentinel-export.timer
systemctl enable --now xz-sentinel-collect.timer
systemctl enable --now xz-sentinel-cloud.timer

# v0.7.0 秒级下发：监听 web-cloud.json / admin.json / policy.json / unban-ignore.json 的写入，
# 一旦后台导入、改范围或解封就立即拉起 export.service（不用给 www sudo 权限、也不用改 php.ini
# 的 disable_functions）。保留 60s timer 与开机 oneshot 兜底（含重启后恢复 iptables 规则）。
cat > /etc/systemd/system/xz-sentinel-kick.path <<EOF
[Unit]
Description=Watch XZ Sentinel web imports / policy / unban changes and trigger export
StartLimitIntervalSec=3
StartLimitBurst=10

[Path]
PathChanged=$BASE/web-cloud.json
PathModified=$BASE/web-cloud.json
PathChanged=$BASE/admin.json
PathModified=$BASE/admin.json
PathChanged=$BASE/policy.json
PathModified=$BASE/policy.json
PathChanged=$BASE/unban-ignore.json
PathModified=$BASE/unban-ignore.json
Unit=xz-sentinel-export.service

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/xz-sentinel-scope.service <<EOF
[Unit]
Description=XZ Sentinel full-port ipset/iptables ban sync
After=network-online.target firewalld.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=XZ_SENTINEL_BASE=$BASE
ExecStart=$BASE/scope.sh

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now xz-sentinel-kick.path
systemctl enable xz-sentinel-scope.service

echo "→ 首次采集（日志较大时可能要几十秒）"
systemctl start xz-sentinel-collect.service || {
    echo "  采集失败，看 systemctl status xz-sentinel-collect.service" >&2
}

# 腾讯云告警：没配密钥时 --auto 只处理 cloud-inbox/，无文件就是空跑，不算错误
if [ -f "$BASE/cloud.py" ]; then
    echo "→ 腾讯云告警同步"
    "$PYTHON" "$BASE/cloud.py" --auto || {
        echo "  同步失败（无密钥时属正常，看上面的提示）" >&2
    }
fi

echo "→ 首次导出"
if "$BASE/export.sh"; then
    echo "  已下发 $(grep -c '^deny' "$BASE/deny.conf" 2>/dev/null || echo 0) 条"
else
    echo "  导出失败，看 /var/log/xz-sentinel.log 与 state/export.json" >&2
fi
systemctl start xz-sentinel-scope.service || true

echo
echo "✓ 安装完成"
echo "  数据目录 $BASE"
echo "  查看状态 systemctl list-timers 'xz-sentinel*' --no-pager"
echo "  手动采集 systemctl start xz-sentinel-collect.service"
echo "  导出日志 tail -f /var/log/xz-sentinel.log"
echo "  接入状态 cat $STATE/nginx.json"
