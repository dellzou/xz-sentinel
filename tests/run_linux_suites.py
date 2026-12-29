#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Linux 下一键跑全部 PHP / Python 测试（无需 PowerShell 写夹具）。
用法：python3 tests/run_linux_suites.py [php路径]
"""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")
PHP = sys.argv[1] if len(sys.argv) > 1 else "php"
PY = sys.executable

failures = []


def run(label, cmd, cwd=ROOT):
    print("\n\033[1m== %s ==\033[0m" % label)
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = (r.stdout or "") + (r.stderr or "")
    print(out.rstrip())
    if r.returncode != 0:
        failures.append(label)
        print("\033[31m%s 失败 (rc=%d)\033[0m" % (label, r.returncode))
    else:
        print("\033[32m%s 通过\033[0m" % label)


def w(base, name, content):
    p = os.path.join(base, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)


def reset(base):
    if os.path.exists(base):
        shutil.rmtree(base)
    os.makedirs(os.path.join(base, "state"), exist_ok=True)
    w(base, "admin.json", '{"bans":[]}')
    w(base, "manual.txt", "")
    w(base, "deny.conf", "")


def run_php_suite(name, script, base_dir, phases):
    for phase, setup in phases:
        reset(base_dir)
        setup(base_dir)
        args = [PHP, os.path.join(TESTS, script)]
        if phase:
            args.append(phase)
        run("%s [%s]" % (name, phase or "default"), args)


# 1. 自包含、自己管理夹具的 PHP 测试
for fn in ["test_data.php", "test_cloud_import.php"]:
    if os.path.exists(os.path.join(TESTS, fn)):
        run(fn, [PHP, os.path.join(TESTS, fn)])


# 2. 渲染冒烟 + 菜单注册（共享 .test-render 夹具）
def setup_render(base):
    now = int(time.time())
    stats = {
        "generated_at": "2026-11-26T11:00:00+0800", "log_size": 123456,
        "today": {
            "date": time.strftime("%Y-%m-%d"), "requests": 1000, "attacks": 42,
            "cats": {"scanner": 20, "injection": 8, "login": 10, "enumerate": 4},
            "hours": [0]*7 + [1,2,5,8,6,4,3,2,2,1,1] + [0]*6,
            "status": {"200": 700, "404": 250, "403": 30, "429": 20}, "throttled": 20,
            "ips": [
                {"ip": "198.51.100.7", "n": 12, "cats": ["scanner", "injection"], "first": "01:22:33", "last": "09:44:12", "ua": "</script><img src=x onerror=alert(1)>"},
                {"ip": "203.0.113.9", "n": 8, "cats": ["login"], "first": "03:10:00", "last": "10:01:00", "ua": "sqlmap/1.7"},
            ],
            "suspects": [{"ip": "192.0.2.55", "n": 250, "s404": 240, "s403": 10, "cats": ["scan404"]}],
        },
        "trend": [{"date": "2026-11-20", "requests": 900, "attacks": 30}, {"date": "2026-11-21", "requests": 950, "attacks": 35}, {"date": "2026-11-22", "requests": 1000, "attacks": 42}],
    }
    w(base, "stats.json", json.dumps(stats))
    past = time.time() - 180
    os.utime(os.path.join(base, "stats.json"), (past, past))
    w(base, "status.json", json.dumps({"generated_at": "2026-11-26T11:00:00+0800", "total_banned": 3, "jails": [
        {"jail": "sshd", "failed": 2, "total_failed": 100, "banned": 2, "total_banned": 50, "ips": ["1.2.3.4", "5.6.7.8"]},
        {"jail": "xz-scanner", "failed": 1, "total_failed": 20, "banned": 1, "total_banned": 5, "ips": ["9.9.9.9"]}]}))
    w(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5", "reason": "手动封禁", "added_at": "2026-11-26 10:00:00"}, {"ip": "2001:db8::1", "reason": "IPv6 测试", "added_at": "2026-11-26 10:05:00"}]}))
    w(base, "manual.txt", "# 手工\n198.51.100.99\n")
    w(base, "deny.conf", "deny 198.51.100.99/32;\ndeny 2001:db8::1/128;\ndeny 172.16.5.5/32;\n")
    w(base, "pending.json", "[]")
    w(base, "cloud.json", json.dumps({
        "updated_at": now, "updated_human": "2026-11-30 13:40:00", "source": "import:net-attack.xlsx", "keep_days": 90,
        "events": [
            {"ip": "203.0.113.77", "count": 359, "first": "2026-10-13 08:00:00", "last": "2026-11-11 06:00:00", "ports": ["80", "8090"], "vulns": ["Laravel framework信息泄露漏洞(CVE-2017-16894)"], "location": "美国", "type": "尝试攻击"},
            {"ip": "198.51.100.99", "count": 12, "first": "2026-11-01 00:00:00", "last": "2026-11-02 00:00:00", "ports": ["80"], "vulns": ["PHP CGI RCE(CVE-2024-4577)"], "location": "新加坡", "type": "尝试攻击"},
            {"ip": "192.0.2.77", "count": 5, "first": "2026-11-03 00:00:00", "last": "2026-11-03 05:00:00", "ports": ["443"], "vulns": [], "location": "未知", "type": "尝试攻击"}]}))
    w(base, "state/export.json", json.dumps({"ok": True, "error": "", "entries": 3, "at": now}))
    w(base, "state/nginx.json", '{"include_found":false,"hint":"未在 nginx 配置中找到 include，请手工在 server 块内加：include /www/server/sentinel/deny.conf;"}')
    w(base, "state/cursor.json", "{}")
    w(base, "state/daily.json", "{}")


render_base = os.path.join(TESTS, ".test-render")
reset(render_base)
setup_render(render_base)
run("test_render.php", [PHP, os.path.join(TESTS, "test_render.php")])
menu_base = os.path.join(TESTS, ".test-menu")
reset(menu_base)
run("test_menu.php", [PHP, os.path.join(TESTS, "test_menu.php")])
if os.path.exists(render_base):
    shutil.rmtree(render_base)
if os.path.exists(menu_base):
    shutil.rmtree(menu_base)


# 3. 封禁状态列
def setup_ban(base):
    w(base, "deny.conf", "deny 203.0.113.5/32;\ndeny 10.0.0.0/8;\ndeny 2001:db8::1/128;\ndeny 9.9.9.9/32;\n")
    w(base, "status.json", json.dumps({"generated_at": "2026-11-26T12:00:00+0800", "total_banned": 2, "jails": [
        {"jail": "sshd", "failed": 0, "total_failed": 10, "banned": 1, "total_banned": 5, "ips": ["198.51.100.77"]},
        {"jail": "xz-scanner", "failed": 0, "total_failed": 5, "banned": 1, "total_banned": 2, "ips": ["9.9.9.9"]}]}))
    w(base, "admin.json", '{"bans":[{"ip":"192.0.2.10","reason":"test","added_at":"2026-11-26 12:00:00"}]}')
    w(base, "manual.txt", "192.0.2.77")


run_php_suite("test_banstatus.php", "test_banstatus.php", os.path.join(TESTS, ".test-banstatus"), [("mixed", setup_ban)])
bbase = os.path.join(TESTS, ".test-banstatus")
if os.path.exists(bbase):
    shutil.rmtree(bbase)


# 4. 自锁保护
def setup_self(base):
    w(base, "self.txt", "# 自己的 IP（一行一个，支持 CIDR）\n203.0.113.9\n198.51.100.0/24\n2001:db8::5\n# 1.2.3.4   注释掉的不算\n")
    w(base, "pending.json", "[]")


run_php_suite("test_selflock.php", "test_selflock.php", os.path.join(TESTS, ".test-selflock"),
              [(p, setup_self) for p in ("clientip", "selfips", "danger")])
sbase = os.path.join(TESTS, ".test-selflock")
if os.path.exists(sbase):
    shutil.rmtree(sbase)


# 5. 组件健康 11 个 phase（对照 tests/run_health.ps1）
def c_stale(p, age):
    t = time.time() - age
    os.utime(os.path.join(p[0], p[1]), (t, t))


def base_healthy(b):
    w(b, "stats.json", '{"today":{},"trend":[]}')
    c_stale((b, "stats.json"), 60)


def ex_at(b, ok_flag=True, err="", age=0, entries=1):
    w(b, "state/export.json", json.dumps({"ok": ok_flag, "error": err, "entries": entries, "at": int(time.time() - age)}))


def ng_ok(b):
    w(b, "state/nginx.json", '{"include_found":true,"site_conf":"/x.conf","http_level":true}')


health_phases = [
    ("fresh", lambda b: None),
    ("healthy", lambda b: (base_healthy(b), w(b, "status.json", '{"jails":[],"total_banned":0}'),
                           w(b, "deny.conf", "deny 203.0.113.5/32;\n"),
                           w(b, "admin.json", '{"bans":[{"ip":"203.0.113.5","reason":"x"}]}'),
                           ex_at(b), ng_ok(b))),
    ("noinclude", lambda b: (base_healthy(b), w(b, "deny.conf", "deny 203.0.113.5/32;\n"),
                             w(b, "state/nginx.json", '{"include_found":false,"hint":"未在 nginx 配置中找到 include，请手工在 server 块内加：include /www/server/sentinel/deny.conf;"}'), ex_at(b))),
    ("exportfail", lambda b: (base_healthy(b), ng_ok(b), ex_at(b, False, "nginx -t 失败，已回滚到上一版", 0, 0))),
    ("exportstale", lambda b: (base_healthy(b), ng_ok(b), ex_at(b, True, "", 3600, 1))),
    ("collectstale", lambda b: (w(b, "stats.json", '{"today":{},"trend":[]}'), c_stale((b, "stats.json"), 3600),
                                w(b, "status.json", '{"jails":[],"total_banned":0}'), c_stale((b, "status.json"), 60), ex_at(b), ng_ok(b))),
    ("drift", lambda b: (base_healthy(b), w(b, "admin.json", '{"bans":[{"ip":"203.0.113.5","reason":"a"},{"ip":"198.51.100.9","reason":"b"}]}'),
                         w(b, "deny.conf", "deny 203.0.113.5/32;\n"), ex_at(b), ng_ok(b))),
    ("activeflags", lambda b: (base_healthy(b), w(b, "admin.json", '{"bans":[{"ip":"2001:db8::1","reason":"v6"},{"ip":"1.2.3.4/24","reason":"cidr"},{"ip":"9.9.9.9","reason":"plain"},{"ip":"10.9.9.9","reason":"covered"}]}'),
                               w(b, "deny.conf", "deny 10.0.0.0/8;\ndeny 172.16.5.5/32;\ndeny 2001:db8::1/128;\ndeny 1.2.3.0/24;\n"),
                               ex_at(b, True, "", 0, 4), ng_ok(b))),
    ("serveronly", lambda b: (base_healthy(b), w(b, "status.json", '{"jails":[],"total_banned":0}'),
                              w(b, "deny.conf", "deny 203.0.113.5/32;\n"), w(b, "admin.json", '{"bans":[{"ip":"203.0.113.5","reason":"x"}]}'),
                              w(b, "state/nginx.json", '{"include_found":true,"site_conf":"/www/server/panel/vhost/nginx/extension/wordpress.local/90-sentinel.conf"}'), ex_at(b))),
    ("cloud", lambda b: (base_healthy(b), w(b, "deny.conf", "deny 198.51.100.99/32;\n"), ex_at(b), ng_ok(b),
                         w(b, "cloud.json", json.dumps({"updated_at": int(time.time()), "updated_human": "2026-11-30 13:40:00", "source": "import:x.xlsx", "keep_days": 90, "events": [
                             {"ip": "203.0.113.77", "count": 359, "first": "2026-10-13 08:00:00", "last": "2026-11-11 06:00:00", "ports": ["80", "8090"], "vulns": ["Laravel"], "location": "美国", "type": "尝试攻击"},
                             {"ip": "198.51.100.99", "count": 12, "first": "2026-11-01 00:00:00", "last": "2026-11-02 00:00:00", "ports": ["80"], "vulns": [], "location": "新加坡", "type": "尝试攻击"},
                             {"ip": "192.0.2.77", "count": 5, "first": "2026-11-03 00:00:00", "last": "2026-11-03 05:00:00", "ports": ["443"], "vulns": [], "location": "未知", "type": "尝试攻击"}]})))),
    ("cloudmissing", lambda b: (base_healthy(b), w(b, "status.json", '{"jails":[],"total_banned":0}'), ex_at(b, True, "", 0, 0), ng_ok(b))),
    ("cloudstale", lambda b: (base_healthy(b), w(b, "status.json", '{"jails":[],"total_banned":0}'), ex_at(b, True, "", 90000, 0), ng_ok(b),
                              w(b, "cloud.json", json.dumps({"updated_at": int(time.time()) - 90000, "updated_human": "2026-11-29 00:00:00", "source": "import:x.xlsx", "keep_days": 90,
                                  "events": [{"ip": "203.0.113.77", "count": 3, "first": "2026-11-01 00:00:00", "last": "2026-11-01 01:00:00", "ports": ["80"], "vulns": [], "location": "", "type": ""}]})))),
    ("xss", lambda b: None),
]
run_php_suite("test_health.php", "test_health.php", os.path.join(TESTS, ".test-health"), health_phases)
hbase = os.path.join(TESTS, ".test-health")
if os.path.exists(hbase):
    shutil.rmtree(hbase)


# 6. Python 测试套件
for fn in ["test_stats.py", "test_cloud.py", "test_export.py", "test_scope.py", "test_reserved_exempt.py",
           "test_crawler_vs_scanner.py", "test_install_nginx.py"]:
    p = os.path.join(TESTS, fn)
    if os.path.exists(p):
        run(fn, [PY, p])

print("\n" + "=" * 60)
if failures:
    print("失败套件（%d）：%s" % (len(failures), ", ".join(failures)))
    sys.exit(1)
print("全部测试套件通过！")
sys.exit(0)
