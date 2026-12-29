#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stats.py 端到端测试：造假 access log，验证分类/状态码/404洪水/自动封禁。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(HERE, "bin", "stats.py")
TODAY = datetime.now().strftime("%d/%b/%Y")
DAY_ISO = datetime.now().strftime("%Y-%m-%d")

fail = 0


def ok(c, label, got=""):
    global fail
    if c:
        print("  PASS  " + label)
    else:
        print("  FAIL  " + label + "  got=" + repr(got))
        fail += 1


tmp = tempfile.mkdtemp(prefix="xzs-test-")
base = os.path.join(tmp, "sentinel")
os.makedirs(os.path.join(base, "state"), exist_ok=True)
log = os.path.join(tmp, "access.log")

lines = []


def L(ip, path, status="200", method="GET", ua="python-requests/2.0"):
    lines.append('%s - - [%s:12:00:00 +0800] "%s %s HTTP/1.1" %s 123 "-" "%s"'
                 % (ip, TODAY, method, path, status, ua))


# 正常访问
for i in range(5):
    L("203.0.113.10", "/posts/hello/")
# 路径探测（命中 SCANNER_RE）
L("198.51.100.7", "/.env", "404")
L("198.51.100.7", "/wp-config.bak", "404")
# 注入
L("198.51.100.8", "/?q=1%20union%20select%202", "500")
# 登录爆破（不是自己人）
for i in range(3):
    L("198.51.100.9", "/wp-login.php", "200", "POST")
# 自己人登录（UA 带 XZSELF），不该计入 login
for i in range(2):
    L("203.0.113.10", "/wp-login.php", "200", "POST", "Mozilla/5.0 XZSELF")
# 404 洪水（不命中任何规则）—— 老版本完全看不见
for i in range(250):
    L("192.0.2.55", "/p/%d" % i, "404")
# 限流
for i in range(7):
    L("192.0.2.66", "/", "429")
# 静态资源（不参与判定）
for i in range(30):
    L("203.0.113.10", "/wp-content/uploads/a%d.png" % i)

with open(log, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

env = dict(os.environ)
env["XZ_SENTINEL_BASE"] = base
env["XZ_SENTINEL_LOG"] = log

r = subprocess.run([sys.executable, SCRIPT], env=env, capture_output=True, text=True)
print(r.stdout.strip())
if r.returncode != 0:
    print(r.stderr)
    sys.exit(1)

with open(os.path.join(base, "stats.json"), encoding="utf-8") as f:
    st = json.load(f)
t = st["today"]

print("\n=== 基础统计 ===")
ok(t["date"] == DAY_ISO, "日期正确", t["date"])
ok(t["requests"] == len(lines), "requests 计数 = 全部行", t["requests"])

print("\n=== 攻击分类 ===")
cats = t["cats"]
ok(cats.get("scanner") == 2, "路径探测 2 次", cats.get("scanner"))
ok(cats.get("injection") == 1, "注入 1 次", cats.get("injection"))
ok(cats.get("login") == 3, "登录爆破只算 3 次（自己人 2 次被排除）", cats.get("login"))

print("\n=== 状态码（老版本解析了却不用） ===")
status = t["status"]
ok(status.get("404", 0) >= 250, "404 被统计", status.get("404"))
ok(status.get("429") == 7, "429 被统计", status.get("429"))
ok(t["throttled"] == 7, "限流计数 = 7", t["throttled"])

print("\n=== 404 洪水识别（老版本完全看不见） ===")
sus = t.get("suspects") or []
ips = {s["ip"]: s for s in sus}
ok("192.0.2.55" in ips, "404 洪水 IP 进入 suspected", list(ips))
if "192.0.2.55" in ips:
    ok(ips["192.0.2.55"]["s404"] == 250, "s404 = 250", ips["192.0.2.55"]["s404"])

print("\n=== v0.6.0：本机不再自动封禁 ===")
# pending.json 不再由 stats.py 产出。404 洪水只进"疑似扫描"表，
# 封不封由人决定（或由腾讯云告警驱动）。
_pend_path = os.path.join(base, "pending.json")
ok(not os.path.exists(_pend_path), "stats.py 不再写 pending.json",
   os.path.exists(_pend_path))
ok(not os.path.exists(os.path.join(base, "admin.json")), "也不写 admin.json")

print("\n=== 静态资源不参与判定 ===")
ok(t["attacks"] == 2 + 1 + 3, "攻击总数不含静态资源", t["attacks"])

print("\n=== 增量：第二次运行不应重复计数 ===")
r2 = subprocess.run([sys.executable, SCRIPT], env=env, capture_output=True, text=True)
print("  " + r2.stdout.strip())
with open(os.path.join(base, "stats.json"), encoding="utf-8") as f:
    st2 = json.load(f)
ok(st2["today"]["requests"] == t["requests"], "增量后 requests 不变",
   st2["today"]["requests"])

print("\n=== 日志轮转（新文件全量重读） ===")
os.remove(log)
with open(log, "w", encoding="utf-8") as f:
    f.write('%s - - [%s:13:00:00 +0800] "GET /.git/config HTTP/1.1" 404 0 "-" "-"\n'
            % ("198.51.100.99", TODAY))
r3 = subprocess.run([sys.executable, SCRIPT], env=env, capture_output=True, text=True)
print("  " + r3.stdout.strip())
with open(os.path.join(base, "stats.json"), encoding="utf-8") as f:
    st3 = json.load(f)
ok(st3["today"]["requests"] == t["requests"] + 1, "轮转后从新文件读",
   st3["today"]["requests"])

shutil.rmtree(tmp, ignore_errors=True)
print("\n" + ("全部通过" if fail == 0 else "有 %d 项失败" % fail))
sys.exit(0 if fail == 0 else 1)
