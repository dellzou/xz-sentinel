#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
保留地址豁免的测试（127.0.0.1 事故回归）。

事故复盘：本机 curl 抓自己的站，226 次 404 → 被判成"404 扫描"→
自动封禁 127.0.0.1 → 本机所有请求 403，wp-cron / 健康检查全废。

两道防线都要验：
  1. stats.py 不把保留地址写进 pending.json
  2. export.sh 即使 pending.json 里被塞了 127.0.0.1，也不写进 deny.conf
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATS = os.path.join(HERE, "bin", "stats.py")
EXPORT = os.path.join(HERE, "bin", "export.sh")
BASH = shutil.which("bash")
TODAY = datetime.now().strftime("%d/%b/%Y")

fail = 0


def ok(c, label, got=""):
    global fail
    if c:
        print("  PASS  " + label)
    else:
        print("  FAIL  " + label + "  got=" + repr(got))
        fail += 1


def L(ip, path, status="404"):
    return ('%s - - [%s:12:00:00 +0800] "GET %s HTTP/1.1" %s 0 "-" "curl/8.4.0"'
            % (ip, TODAY, path, status))


print("=" * 60)
print("第一道防线：stats.py 把保留地址标成 exempt（不可封）")
print("=" * 60)

tmp = tempfile.mkdtemp(prefix="xzs-exempt-")
base = os.path.join(tmp, "sentinel")
os.makedirs(os.path.join(base, "state"), exist_ok=True)
log = os.path.join(tmp, "access.log")

lines = []
# 保留地址：各刷 300 次 404（远超 SUGGEST_BAN_404=200）
for i in range(300):
    lines.append(L("127.0.0.1", "/nope-%d" % i))
for i in range(300):
    lines.append(L("10.1.2.3", "/nope-%d" % i))
for i in range(300):
    lines.append(L("192.168.1.9", "/nope-%d" % i))
for i in range(300):
    lines.append(L("::1", "/nope-%d" % i))
# 一个真实的公网扫描者：应该能被封
for i in range(300):
    lines.append(L("203.0.113.66", "/nope-%d" % i))
# self.txt 里登记的公网 IP：即使刷 404 也不可封
for i in range(300):
    lines.append(L("198.51.100.7", "/nope-%d" % i))

with open(log, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

# self.txt 登记 198.51.100.7
with open(os.path.join(base, "self.txt"), "w", encoding="utf-8") as f:
    f.write("# 自己的 IP\n198.51.100.7\n")

env = dict(os.environ)
env["XZ_SENTINEL_BASE"] = base
env["XZ_SENTINEL_LOG"] = log

r = subprocess.run([sys.executable, STATS], env=env, capture_output=True,
                   text=True, encoding="utf-8", errors="replace")
print(r.stdout.strip())

# v0.6.0：stats.py 不再产出任何封禁名单，只产出"这条能不能封"的判断。
ok(not os.path.exists(os.path.join(base, "pending.json")),
   "stats.py 不写 pending.json（本机不自动封禁）")

stats = json.load(open(os.path.join(base, "stats.json"), encoding="utf-8"))
sus = {s["ip"]: s for s in (stats["today"].get("suspects") or [])}

# 保留地址仍然要出现在表里（看得到），但必须标 exempt —— 面板据此不给按钮。
ok(sus.get("127.0.0.1", {}).get("exempt") is True, "127.0.0.1 标 exempt（事故主因）", sus.get("127.0.0.1"))
ok(sus.get("10.1.2.3", {}).get("exempt") is True, "内网 10/8 标 exempt", sus.get("10.1.2.3"))
ok(sus.get("192.168.1.9", {}).get("exempt") is True, "内网 192.168/16 标 exempt", sus.get("192.168.1.9"))
ok(sus.get("::1", {}).get("exempt") is True, "IPv6 回环标 exempt", sus.get("::1"))
ok(sus.get("198.51.100.7", {}).get("exempt") is True, "self.txt 里的 IP 标 exempt", sus.get("198.51.100.7"))
ok(sus.get("203.0.113.66", {}).get("exempt") is False, "真实公网扫描者可封（豁免没扩大化）",
   sus.get("203.0.113.66"))

ok("127.0.0.1" in sus, "127.0.0.1 仍出现在疑似扫描列表（可见但不封）", list(sus))
ok(sus.get("203.0.113.66", {}).get("kind") == "scanner", "公网扫描者判 scanner",
   sus.get("203.0.113.66", {}).get("kind"))

shutil.rmtree(tmp, ignore_errors=True)

print()
print("=" * 60)
print("第二道防线：export.sh 拒绝把保留地址写进 deny.conf")
print("=" * 60)

if not BASH:
    print("跳过：找不到 bash")
    sys.exit(0 if fail == 0 else 1)

tmp = tempfile.mkdtemp(prefix="xzs-exp-ex-")
base = os.path.join(tmp, "sentinel")
os.makedirs(os.path.join(base, "state"), exist_ok=True)

# 假 nginx：用 bash 脚本（Git Bash 下能被 /bin/sh 执行）
fake_nginx = os.path.join(tmp, "nginx")
with open(fake_nginx, "w", newline="\n") as f:
    f.write("#!/bin/sh\nexit 0\n")
os.chmod(fake_nginx, 0o755)


def run_export():
    e = dict(os.environ)
    e["XZ_SENTINEL_BASE"] = base
    e["XZ_NGINX_BIN"] = fake_nginx
    e["XZ_SENTINEL_LOG"] = os.path.join(tmp, "s.log")
    return subprocess.run([BASH, EXPORT], env=e, capture_output=True,
                          text=True, encoding="utf-8", errors="replace")


# 恶意/误操作的 cloud.json：塞进一堆保留地址
# （v0.6.0 起 pending.json 已不是封禁来源，真实风险面变成 cloud.json）
with open(os.path.join(base, "cloud.json"), "w") as f:
    json.dump({"events": [
        {"ip": "127.0.0.1", "count": 226},
        {"ip": "10.0.0.0/8", "count": 1},
        {"ip": "192.168.0.0/16", "count": 1},
        {"ip": "::1", "count": 1},
        {"ip": "169.254.0.0/16", "count": 1},
        {"ip": "203.0.113.66", "count": 300},
    ]}, f)
# admin.json 里既有一堆保留地址，也有一条合法的——否则合并出 0 条会触发
# "admin.json 非空却合并为 0 条"的保护，测不到想测的东西
with open(os.path.join(base, "admin.json"), "w") as f:
    json.dump({"bans": [{"ip": "127.0.0.1"}, {"ip": "198.51.100.7"},
                        {"ip": "198.18.0.5"}]}, f)
# self.txt 保护 198.51.100.7
with open(os.path.join(base, "self.txt"), "w") as f:
    f.write("198.51.100.7\n")
with open(os.path.join(base, "manual.txt"), "w") as f:
    f.write("")

r = run_export()
print(r.stdout.strip())
if r.stderr.strip():
    print("stderr:", r.stderr.strip()[:400])

deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
print("\ndeny.conf:\n%s" % deny)

ok("127.0.0.1" not in deny, "127.0.0.1 未写入 deny.conf", deny)
ok("10.0.0.0/8" not in deny, "10/8 未写入 deny.conf", deny)
ok("192.168.0.0/16" not in deny, "192.168/16 未写入 deny.conf", deny)
ok("::1" not in deny, "IPv6 回环未写入", deny)
ok("169.254" not in deny, "链路本地未写入", deny)
ok("198.51.100.7" not in deny, "self.txt 里的 IP 未写入", deny)
ok("203.0.113.66" in deny, "真实公网 IP 正常写入", deny)
ok("198.18.0.5" in deny, "admin.json 的合法条目未被连坐丢弃", deny)

print()
print("=" * 60)
print("第三道防线：manual.txt（root 手工）允许封内网")
print("=" * 60)

with open(os.path.join(base, "manual.txt"), "w") as f:
    f.write("10.9.9.9\n")
with open(os.path.join(base, "admin.json"), "w") as f:
    json.dump({"bans": [{"ip": "198.18.0.5"}]}, f)
with open(os.path.join(base, "cloud.json"), "w") as f:
    json.dump({"events": []}, f)

run_export()
deny2 = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok("10.9.9.9/32" in deny2, "root 手工写的内网 IP 允许下发（保留判断权）", deny2)

shutil.rmtree(tmp, ignore_errors=True)

print()
print("全部通过" if fail == 0 else "有 %d 项失败" % fail)
sys.exit(0 if fail == 0 else 1)
