#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
export.sh 端到端测试（在 Linux/WSL 或 Git Bash 下跑）。

重点验证三个曾能让闭环白干的缺陷：
  1. python3 失败时不能拿空文件覆盖 deny.conf（会把封禁全清空）
  2. nginx 用绝对路径，不依赖 systemd 的 PATH
  3. 每次执行写 state/export.json，供看板判断下发是否正常
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPORT = os.path.join(HERE, "bin", "export.sh")
BASH = shutil.which("bash")

fail = 0


def ok(c, label, got=""):
    global fail
    if c:
        print("  PASS  " + label)
    else:
        print("  FAIL  " + label + "  got=" + repr(got))
        fail += 1


def setup():
    tmp = tempfile.mkdtemp(prefix="xzs-exp-")
    base = os.path.join(tmp, "sentinel")
    os.makedirs(os.path.join(base, "state"), exist_ok=True)
    # 假的 nginx：记录被调用的参数，-t 永远成功
    fake_nginx = os.path.join(tmp, "nginx")
    with open(fake_nginx, "w") as f:
        f.write('#!/bin/sh\necho "$@" >> "%s/nginx.calls"\nexit 0\n' % tmp)
    os.chmod(fake_nginx, 0o755)
    return tmp, base, fake_nginx


def write(base, name, content):
    with open(os.path.join(base, name), "w", encoding="utf-8") as f:
        f.write(content)


def run(base, nginx, extra_env=None):
    env = dict(os.environ)
    env["XZ_SENTINEL_BASE"] = base
    env["XZ_NGINX_BIN"] = nginx
    env["XZ_SENTINEL_LOG"] = os.path.join(os.path.dirname(base), "sentinel.log")
    if extra_env:
        env.update(extra_env)
    return subprocess.run([BASH, EXPORT], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")


if not BASH:
    # 77 = 跳过（不是通过）。上层据此区分"没测"和"测过且通过"。
    print("跳过：找不到 bash，无法验证 export.sh")
    sys.exit(77)

print("=== 1. 正常合并三份名单 ===")
tmp, base, nginx = setup()
write(base, "manual.txt", "# comment\n198.51.100.7\n")
write(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5", "reason": "x"}]}))
write(base, "cloud.json", json.dumps({"events": [{"ip": "192.0.2.9", "count": 7}]}))
r = run(base, nginx)
ok(r.returncode == 0, "退出码 0", r.returncode)
deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok("deny 198.51.100.7/32;" in deny, "manual.txt 已合并", deny)
ok("deny 203.0.113.5/32;" in deny, "admin.json 已合并", deny)
ok("deny 192.0.2.9/32;" in deny, "cloud.json 已合并（腾讯云链路通）", deny)
ok("198.51.100.7/32" in deny and "198.51.100.7;" not in deny.replace("/32;", ""),
   "输出为规范化 CIDR", deny)
calls = open(os.path.join(tmp, "nginx.calls"), encoding="utf-8", errors="replace").read()
ok("-s reload" in calls.replace("\n", " "), "调用了 nginx reload", calls)
exp = json.load(open(os.path.join(base, "state", "export.json"), encoding="utf-8"))
ok(exp["ok"] is True and exp["entries"] == 3, "export.json 记录成功与条数", exp)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 2. 非法 IP 必须丢弃，不做尽力修复 ===")
tmp, base, nginx = setup()
write(base, "admin.json", json.dumps({"bans": [
    {"ip": "1.2.3.4; } server { listen 80"},  # 注入尝试
    {"ip": "0.0.0.0/0"},                      # 前缀过大
    {"ip": "not-an-ip"},
    {"ip": "203.0.113.77"},                   # 唯一合法
]}))
write(base, "manual.txt", "")
r = run(base, nginx)
deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok("203.0.113.77/32" in deny, "合法条目保留", deny)
ok("listen" not in deny, "注入内容未进入配置", deny)
ok("0.0.0.0/0" not in deny, "超宽网段被丢弃", deny)
ok(deny.count("deny") == 1, "只有 1 条", deny.count("deny"))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 3. 关键回归：名单清空不能误删已有 deny.conf ===")
tmp, base, nginx = setup()
write(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5"}]}))
write(base, "manual.txt", "")
run(base, nginx)
before = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok("203.0.113.5/32" in before, "先建立一条封禁")
# 现在把 admin.json 写成空列表 —— 这是正常的"全部解封"，应该允许
write(base, "admin.json", json.dumps({"bans": []}))
r = run(base, nginx)
after = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok(after.strip() == "", "正常解封后 deny.conf 为空", after.strip()[:80])
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 4. 关键回归：admin.json 非空但合并出 0 条时拒绝覆盖 ===")
tmp, base, nginx = setup()
write(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5"}]}))
write(base, "manual.txt", "")
run(base, nginx)
before = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
# 制造异常：admin.json 里有 ip 字段，但全是非法值 → 合并出 0 条
write(base, "admin.json", json.dumps({"bans": [{"ip": "garbage"}]}))
r = run(base, nginx)
after = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok(r.returncode != 0, "异常时退出码非 0", r.returncode)
ok(after == before, "原 deny.conf 未被清空（旧版会全清）", after[:80])
exp = json.load(open(os.path.join(base, "state", "export.json"), encoding="utf-8"))
ok(exp["ok"] is False, "export.json 记录失败原因", exp)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 5. nginx -t 失败必须回滚 ===")
tmp, base, nginx = setup()
bad = os.path.join(tmp, "nginx-bad")
with open(bad, "w") as f:
    f.write('#!/bin/sh\nif [ "$1" = "-t" ]; then exit 1; fi\nexit 0\n')
os.chmod(bad, 0o755)
write(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5"}]}))
write(base, "manual.txt", "")
open(os.path.join(base, "deny.conf"), "w").write("deny 10.1.1.1/32;\n")
r = run(base, bad)
deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok(r.returncode != 0, "nginx -t 失败时退出码非 0", r.returncode)
ok("10.1.1.1/32" in deny, "回滚到上一版内容", deny)
ok("203.0.113.5" not in deny, "失败的新内容未留下", deny)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 6. 内容无变化时不 reload（幂等） ===")
tmp, base, nginx = setup()
write(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5"}]}))
write(base, "manual.txt", "")
run(base, nginx)
open(os.path.join(tmp, "nginx.calls"), "w").close()
run(base, nginx)
calls = open(os.path.join(tmp, "nginx.calls"), encoding="utf-8", errors="replace").read()
ok("reload" not in calls, "无变化不 reload", calls)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 7. 找不到 nginx 时明确报错，而不是静默 ===")
tmp, base, nginx = setup()
write(base, "admin.json", json.dumps({"bans": [{"ip": "203.0.113.5"}]}))
write(base, "manual.txt", "")
r = run(base, "/nonexistent/nginx")
ok(r.returncode != 0, "找不到 nginx 时退出码非 0", r.returncode)
ok("nginx" in (r.stdout + r.stderr), "错误信息提到 nginx", r.stdout + r.stderr)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 8. 腾讯云告警（cloud.json）是第三路封禁来源 ===")
tmp, base, nginx = setup()
write(base, "manual.txt", "")
write(base, "admin.json", json.dumps({"bans": []}))
write(base, "cloud.json", json.dumps({
    "updated_at": 1,
    "events": [{"ip": "198.18.0.9", "count": 359, "ports": ["80"]}],
}))
r = run(base, nginx)
deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok(r.returncode == 0, "退出码 0", r.returncode)
ok("deny 198.18.0.9/32;" in deny, "cloud.json 的 IP 已下发", deny)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 8b. v0.6.0：pending.json 不再被读取（本机不做自动封禁）===")
tmp, base, nginx = setup()
write(base, "manual.txt", "")
write(base, "admin.json", json.dumps({"bans": []}))
write(base, "cloud.json", json.dumps({"events": []}))
# 就算有人（或老版本定时器）还留着 pending.json，也不能进 deny.conf
write(base, "pending.json", json.dumps([{"ip": "192.0.2.44", "reason": "老旧自动封禁"}]))
r = run(base, nginx)
deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok("192.0.2.44" not in deny, "pending.json 里的 IP 未被下发", deny)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 9. cloud.json 里的保留地址/自身地址仍被拦（不走 allow_private）===")
tmp, base, nginx = setup()
write(base, "manual.txt", "")
write(base, "admin.json", json.dumps({"bans": []}))
write(base, "self.txt", "203.0.113.10\n")
write(base, "cloud.json", json.dumps({"events": [
    {"ip": "127.0.0.1", "count": 9},
    {"ip": "10.0.0.9", "count": 9},
    {"ip": "203.0.113.10", "count": 9},
    {"ip": "198.18.0.10", "count": 9},
]}))
r = run(base, nginx)
deny = open(os.path.join(base, "deny.conf"), encoding="utf-8").read()
ok("127.0.0.1" not in deny, "本机回环未写入", deny)
ok("10.0.0.9" not in deny, "内网未写入", deny)
ok("203.0.113.10" not in deny, "自身公网 IP 未写入", deny)
ok("198.18.0.10/32" in deny, "正常公网 IP 写入", deny)
shutil.rmtree(tmp, ignore_errors=True)

print("\n" + ("全部通过" if fail == 0 else "有 %d 项失败" % fail))
sys.exit(0 if fail == 0 else 1)
